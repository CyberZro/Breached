use crate::db::{Actor, Fault, Result, address, millis, permitted, reference, utc};
use serde::Deserialize;
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use tokio_postgres::Transaction;
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Intake {
    asset_id: Uuid,
    connection: Uuid,
    policy: String,
    source_key: Option<String>,
    import_id: Option<Uuid>,
    record: Option<u32>,
    destination: String,
    #[serde(with = "time::serde::rfc3339")]
    event_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    collected_at: OffsetDateTime,
    evidence_ref: String,
}
async fn can_write(tx: &Transaction<'_>, actor: &Actor, asset: Uuid) -> Result<()> {
    if !tx
        .query_one("SELECT desk.can_record($1,$2)", &[&actor.org, &asset])
        .await?
        .get::<_, bool>(0)
    {
        return Err(Fault::denied());
    }
    Ok(())
}
async fn event(
    tx: &Transaction<'_>,
    actor: &Actor,
    id: Uuid,
    version: i64,
    kind: &str,
    at: OffsetDateTime,
    data: Value,
) -> Result<()> {
    let inserted=tx.execute("INSERT INTO desk.case_events(org_id,asset_id,case_id,version,kind,principal_id,happened_at,details)
        SELECT org_id,asset_id,case_id,$3,$4,$5,$6,$7 FROM desk.cases WHERE org_id=$1 AND case_id=$2",
        &[&actor.org,&id,&version,&kind,&actor.id,&at,&data]).await?;
    if inserted != 1 {
        return Err(Fault::denied());
    }
    Ok(())
}
pub async fn ingest(
    tx: &Transaction<'_>,
    actor: &Actor,
    input: Intake,
    now: OffsetDateTime,
    synthetic: bool,
) -> Result<Value> {
    can_write(tx, actor, input.asset_id).await?;
    millis(input.event_at)?;
    millis(input.collected_at)?;
    reference(&input.evidence_ref)?;
    let dest = address(&input.destination)?;
    if input.event_at > input.collected_at || input.collected_at > now {
        return Err(Fault::invalid());
    }
    let source=tx.query_opt("SELECT family FROM desk.source_scopes WHERE (org_id,asset_id,connection_id,policy_version)=($1,$2,$3,$4) AND intake",
        &[&actor.org,&input.asset_id,&input.connection,&input.policy]).await?.ok_or_else(Fault::denied)?;
    let family: String = source.get(0);
    let key = match (
        family.as_str(),
        input.source_key,
        input.import_id,
        input.record,
    ) {
        ("synthetic_hostinger", Some(s), None, None) if synthetic => {
            reference(&s)?;
            s
        }
        ("manual_reviewed", None, Some(import), Some(record)) => {
            format!("manual:{import}:{record}")
        }
        _ => return Err(Fault::invalid()),
    };
    let doc = json!({"surface":"email_action_log","basis":if family=="synthetic_hostinger"{"synthetic_fixture"}else{"analyst_collected"},
        "evidence_ref":input.evidence_ref,"destination":dest,"destination_original":input.destination,"event_at":utc(input.event_at),"collected_at":utc(input.collected_at),"result":"success"});
    // Serialize delivery identity, then finding identity. All importers use the same order.
    for lock in [
        format!("event/{}/{}/{}", actor.org, input.connection, key),
        format!("rule/{}/{}/{}", actor.org, input.asset_id, dest),
    ] {
        tx.query_one(
            "SELECT pg_advisory_xact_lock(hashtextextended($1,0))",
            &[&lock],
        )
        .await?;
    }
    if let Some(r)=tx.query_opt("SELECT o.observation_id,o.asset_id,o.details,l.case_id,o.policy_version FROM desk.observations o
        JOIN desk.case_evidence l USING(org_id,asset_id,observation_id) WHERE o.org_id=$1 AND o.connection_id=$2 AND o.source_event_key=$3",
        &[&actor.org,&input.connection,&key]).await?{
        let id:Uuid=r.get(3);let original:Value=r.get(2);
        if r.get::<_,Option<String>>(4).is_none(){return Err(Fault(axum::http::StatusCode::CONFLICT,"legacy_review_required"))}
        if r.get::<_,Uuid>(1)!=input.asset_id{return Err(Fault::conflict())}
        if original==doc && r.get::<_,Option<String>>(4).as_deref()==Some(&input.policy){return Ok(json!({"id":id,"outcome":"replay"}))}
        let obs:Uuid=r.get(0);let revision=json!({"policy":input.policy,"evidence":doc});
        let added=tx.execute("INSERT INTO desk.observation_revisions(org_id,asset_id,observation_id,proposed) SELECT $1,$2,$3,$4
            WHERE NOT EXISTS(SELECT 1 FROM desk.observation_revisions WHERE org_id=$1 AND observation_id=$3 AND proposed=$4)",
            &[&actor.org,&input.asset_id,&obs,&revision]).await?;
        if added==1{let v=bump(tx,actor,id).await?;event(tx,actor,id,v,"revision_review",now,json!({"observation":obs,"reason":"conflicting source payload"})).await?}
        return Ok(json!({"id":id,"outcome":"revision_review"}))
    }
    let existing=tx.query_opt("SELECT case_id,connection_id,policy_version FROM desk.case_rules WHERE org_id=$1 AND asset_id=$2 AND destination=$3",
        &[&actor.org,&input.asset_id,&dest]).await?;
    let (id, first) = if let Some(r) = existing {
        if r.get::<_, Uuid>(1) != input.connection || r.get::<_, String>(2) != input.policy {
            return Err(Fault::conflict());
        }
        (r.get(0), false)
    } else {
        let id: Uuid = tx
            .query_one(
                "INSERT INTO desk.cases(org_id,asset_id,workflow_ready) VALUES($1,$2,true) RETURNING case_id",
                &[&actor.org, &input.asset_id],
            )
            .await?
            .get(0);
        tx.execute("INSERT INTO desk.case_rules(org_id,asset_id,case_id,destination,connection_id,policy_version) VALUES($1,$2,$3,$4,$5,$6)",
           &[&actor.org,&input.asset_id,&id,&dest,&input.connection,&input.policy]).await?;
        (id, true)
    };
    tx.query_one(
        "SELECT version FROM desk.cases WHERE org_id=$1 AND case_id=$2 FOR UPDATE",
        &[&actor.org, &id],
    )
    .await?;
    let obs:Uuid=tx.query_one("INSERT INTO desk.observations(org_id,asset_id,connection_id,policy_version,source_event_key,assertion,source_time_raw,event_at,time_precision,collected_at,details,ingested_at)
        VALUES($1,$2,$3,$4,$5,'forwarder_created',$6,$7,'millisecond',$8,$9,$10) RETURNING observation_id",
        &[&actor.org,&input.asset_id,&input.connection,&input.policy,&key,&utc(input.event_at),&input.event_at,&input.collected_at,&doc,&now]).await?.get(0);
    tx.execute(
        "INSERT INTO desk.case_evidence VALUES($1,$2,$3,$4)",
        &[&actor.org, &input.asset_id, &id, &obs],
    )
    .await?;
    let last=tx.query_opt("SELECT closed_at FROM desk.occurrences WHERE org_id=$1 AND case_id=$2 ORDER BY opened_at DESC LIMIT 1",&[&actor.org,&id]).await?;
    let new_period = first
        || last.is_some_and(|r| {
            r.get::<_, Option<OffsetDateTime>>(0)
                .is_some_and(|t| input.event_at > t)
        });
    let kind = if new_period {
        tx.execute("INSERT INTO desk.occurrences(org_id,asset_id,case_id,creation_id,opened_at) VALUES($1,$2,$3,$4,$5)",
            &[&actor.org,&input.asset_id,&id,&obs,&input.event_at]).await?;
        if first {
            "forwarder_created"
        } else {
            tx.execute("UPDATE desk.cases SET state='triage',reopened=true,needs_recheck=false,rule_authorization='unknown',mitigation='unverified',reported_at=NULL,verified_at=NULL,offered_to=NULL WHERE org_id=$1 AND case_id=$2",&[&actor.org,&id]).await?;
            "forwarder_recreated"
        }
    } else {
        tx.execute(
            "UPDATE desk.cases SET needs_recheck=true WHERE org_id=$1 AND case_id=$2",
            &[&actor.org, &id],
        )
        .await?;
        "request_fresh_configuration"
    };
    let version = if first { 1 } else { bump(tx, actor, id).await? };
    event(
        tx,
        actor,
        id,
        version,
        kind,
        input.event_at,
        json!({"observation":obs,"evidence_ref":input.evidence_ref}),
    )
    .await?;
    Ok(json!({"id":id,"outcome":kind}))
}
async fn bump(tx: &Transaction<'_>, actor: &Actor, id: Uuid) -> Result<i64> {
    Ok(tx.query_one("UPDATE desk.cases SET version=version+1,updated_at=statement_timestamp() WHERE org_id=$1 AND case_id=$2 RETURNING version",&[&actor.org,&id]).await?.get(0))
}
struct LockedCase {
    asset: Uuid,
    owner: Option<Uuid>,
    offered: Option<Uuid>,
    mitigation: String,
    reported_at: Option<OffsetDateTime>,
    verified_at: Option<OffsetDateTime>,
    needs_recheck: bool,
    destination: String,
    connection: Uuid,
    policy: String,
}
async fn locked(
    tx: &Transaction<'_>,
    actor: &Actor,
    id: Uuid,
    expected: i64,
) -> Result<LockedCase> {
    let asset = tx
        .query_opt(
            "SELECT asset_id FROM desk.cases WHERE org_id=$1 AND case_id=$2",
            &[&actor.org, &id],
        )
        .await?
        .ok_or_else(Fault::hidden)?
        .get(0);
    can_write(tx, actor, asset).await?;
    let r=tx.query_opt("SELECT c.asset_id,c.version,c.accepted_owner,c.offered_to,c.mitigation,c.reported_at,
        r.destination,r.connection_id,r.policy_version,c.needs_recheck,c.verified_at FROM desk.cases c JOIN desk.case_rules r USING(org_id,asset_id,case_id)
        WHERE c.org_id=$1 AND c.case_id=$2 FOR UPDATE OF c",&[&actor.org,&id]).await?.ok_or_else(Fault::hidden)?;
    if r.get::<_, i64>("version") != expected {
        return Err(Fault::conflict());
    }
    Ok(LockedCase {
        asset: r.get("asset_id"),
        owner: r.get("accepted_owner"),
        offered: r.get("offered_to"),
        mitigation: r.get("mitigation"),
        reported_at: r.get("reported_at"),
        verified_at: r.get("verified_at"),
        needs_recheck: r.get("needs_recheck"),
        destination: r.get("destination"),
        connection: r.get("connection_id"),
        policy: r.get("policy_version"),
    })
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Action {
    expected_version: i64,
    kind: String,
    target: Option<Uuid>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    occurred_at: Option<OffsetDateTime>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    collected_at: Option<OffsetDateTime>,
    evidence_ref: Option<String>,
    statement_by: Option<String>,
    ip: Option<std::net::IpAddr>,
}
pub async fn act(
    tx: &Transaction<'_>,
    actor: &Actor,
    id: Uuid,
    input: Action,
    now: OffsetDateTime,
) -> Result<Value> {
    let row = locked(tx, actor, id, input.expected_version).await?;
    let asset = row.asset;
    let owner = row.owner;
    let offered = row.offered;
    let is_evidence = matches!(
        input.kind.as_str(),
        "owner_statement" | "access_log" | "record_mitigation"
    );
    if let Some(t) = input.occurred_at {
        millis(t)?
    }
    if let Some(t) = input.collected_at {
        millis(t)?
    }
    if !is_evidence && (input.occurred_at.is_some() || input.collected_at.is_some()) {
        return Err(Fault::invalid());
    }
    let at = input.occurred_at.unwrap_or(now);
    let collected = input.collected_at.unwrap_or(at);
    if at > collected || collected > now {
        return Err(Fault::invalid());
    }
    let mut data = json!({});
    match input.kind.as_str() {
        "accept_assignment" if owner.is_none() => {
            tx.execute("UPDATE desk.cases SET accepted_owner=$3,state='investigating' WHERE org_id=$1 AND case_id=$2",&[&actor.org,&id,&actor.id]).await?;
        }
        "accept_handoff" if offered == Some(actor.id) => {
            tx.execute("UPDATE desk.cases SET accepted_owner=$3,offered_to=NULL WHERE org_id=$1 AND case_id=$2",&[&actor.org,&id,&actor.id]).await?;
            data = json!({"from":owner,"to":actor.id});
        }
        "offer_handoff" if owner == Some(actor.id) => {
            let target = input
                .target
                .filter(|t| *t != actor.id)
                .ok_or_else(Fault::invalid)?;
            if tx
                .query_opt(
                    "SELECT 1 FROM desk.responders($1,$2) WHERE principal_id=$3",
                    &[&actor.org, &asset, &target],
                )
                .await?
                .is_none()
            {
                return Err(Fault::denied());
            }
            tx.execute(
                "UPDATE desk.cases SET offered_to=$3 WHERE org_id=$1 AND case_id=$2",
                &[&actor.org, &id, &target],
            )
            .await?;
            data = json!({"from":actor.id,"to":target});
        }
        "owner_statement" | "access_log" | "record_mitigation" if owner == Some(actor.id) => {
            let evidence = input.evidence_ref.as_deref().ok_or_else(Fault::invalid)?;
            reference(evidence)?;
            if input.occurred_at.is_none() {
                return Err(Fault::invalid());
            }
            data = json!({"basis":"analyst_collected","evidence_ref":evidence});
            if input.kind == "record_mitigation" {
                if row.mitigation == "verified_absent_on_checked_surface" {
                    return Err(Fault::conflict());
                }
                let open=tx.query_opt("SELECT opened_at FROM desk.occurrences WHERE org_id=$1 AND case_id=$2 AND closed_at IS NULL",&[&actor.org,&id]).await?.ok_or_else(Fault::conflict)?;
                if at < open.get::<_, OffsetDateTime>(0) {
                    return Err(Fault::invalid());
                }
                tx.execute("UPDATE desk.cases SET mitigation='reported_pending_verification',reported_at=$3 WHERE org_id=$1 AND case_id=$2",&[&actor.org,&id,&at]).await?;
            } else {
                let conn = row.connection;
                let policy = row.policy;
                if tx.query_opt("SELECT 1 FROM desk.source_scopes WHERE (org_id,asset_id,connection_id,policy_version)=($1,$2,$3,$4) AND intake",&[&actor.org,&asset,&conn,&policy]).await?.is_none(){return Err(Fault::denied())}
                if input.kind == "owner_statement" {
                    let speaker = input.statement_by.as_deref().ok_or_else(Fault::invalid)?;
                    reference(speaker)?;
                    data["statement_by"] = json!(speaker);
                    data["surface"] = json!("mailbox_owner_statement");
                    data["assertion"] = json!("owner_reports_unauthorized");
                    tx.execute("UPDATE desk.cases SET rule_authorization='owner_reports_unauthorized' WHERE org_id=$1 AND case_id=$2",&[&actor.org,&id]).await?;
                } else {
                    data["surface"] = json!("email_access_log");
                    data["ip"] = json!(input.ip.ok_or_else(Fault::invalid)?.to_string());
                    data["actor_attribution"] = json!("unknown");
                }
                let obs:Uuid=tx.query_one("INSERT INTO desk.observations(org_id,asset_id,connection_id,policy_version,assertion,source_time_raw,event_at,time_precision,collected_at,details,ingested_at)
                  VALUES($1,$2,$3,$4,$5,$6,$7,'millisecond',$8,$9,$10) RETURNING observation_id",&[&actor.org,&asset,&conn,&policy,&input.kind,&utc(at),&at,&collected,&data,&now]).await?.get(0);
                tx.execute(
                    "INSERT INTO desk.case_evidence VALUES($1,$2,$3,$4)",
                    &[&actor.org, &asset, &id, &obs],
                )
                .await?;
                data["observation"] = json!(obs);
            }
        }
        "accept_assignment" | "accept_handoff" | "offer_handoff" | "owner_statement"
        | "access_log" | "record_mitigation" => return Err(Fault::conflict()),
        _ => return Err(Fault::invalid()),
    }
    let version = bump(tx, actor, id).await?;
    event(tx, actor, id, version, &input.kind, at, data).await?;
    Ok(json!({"id":id,"version":version}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Check {
    expected_version: i64,
    checked_asset: Uuid,
    destination: String,
    surface: String,
    result: String,
    complete: bool,
    #[serde(with = "time::serde::rfc3339")]
    snapshot_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    collected_at: OffsetDateTime,
    evidence_ref: String,
}
pub async fn verify(
    tx: &Transaction<'_>,
    actor: &Actor,
    id: Uuid,
    input: Check,
    now: OffsetDateTime,
) -> Result<Value> {
    let row = locked(tx, actor, id, input.expected_version).await?;
    let asset = row.asset;
    if row.owner != Some(actor.id)
        || !permitted(tx, actor, input.checked_asset, "view_evidence").await?
        || !permitted(tx, actor, input.checked_asset, "act_on_case").await?
    {
        return Err(Fault::denied());
    }
    let pending = row.mitigation == "reported_pending_verification";
    if !pending && !row.needs_recheck {
        return Err(Fault::conflict());
    }
    let latest:OffsetDateTime=tx.query_one("SELECT max(o.event_at) FROM desk.observations o JOIN desk.case_evidence l USING(org_id,asset_id,observation_id) WHERE o.org_id=$1 AND l.case_id=$2 AND o.assertion IN ('forwarder_created','forwarder_present')",&[&actor.org,&id]).await?.get::<_,Option<OffsetDateTime>>(0).ok_or_else(Fault::conflict)?;
    let baseline = [Some(latest), row.reported_at, row.verified_at]
        .into_iter()
        .flatten()
        .max()
        .unwrap_or(latest);
    millis(input.snapshot_at)?;
    millis(input.collected_at)?;
    reference(&input.surface)?;
    reference(&input.evidence_ref)?;
    let dest = address(&input.destination)?;
    if !matches!(input.result.as_str(), "absent" | "present" | "timeout") {
        return Err(Fault::invalid());
    }
    let conn = row.connection;
    let policy = row.policy;
    let scope=tx.query_opt("SELECT recheck FROM desk.source_scopes WHERE (org_id,asset_id,connection_id,policy_version)=($1,$2,$3,$4)",&[&actor.org,&input.checked_asset,&conn,&policy]).await?.ok_or_else(Fault::denied)?;
    let (outcome, reason) =
        if !scope.get::<_, bool>(0) || input.surface != "current_forwarding_configuration" {
            ("unsupported", "unsupported_surface")
        } else if input.checked_asset != asset || dest != row.destination {
            ("indeterminate", "rule_scope_mismatch")
        } else if !input.complete || input.result == "timeout" {
            ("indeterminate", "incomplete_collection")
        } else if input.snapshot_at <= baseline
            || input.snapshot_at > input.collected_at
            || input.collected_at > now
            || now - input.snapshot_at > Duration::hours(1)
        {
            ("indeterminate", "stale_or_incomparable_time")
        } else {
            match input.result.as_str() {
                "absent" => ("absent", "fresh_complete_match"),
                "present" => ("present", "rule_present"),
                _ => return Err(Fault::invalid()),
            }
        };
    let evidence = json!({"basis":"analyst_collected","surface":input.surface,"result":input.result,"complete":input.complete,"destination":dest,
        "snapshot_at":utc(input.snapshot_at),"collected_at":utc(input.collected_at),"evidence_ref":input.evidence_ref,"connection":conn,"policy":policy});
    if outcome == "absent" && pending {
        if tx.execute("UPDATE desk.occurrences SET closed_at=$3 WHERE org_id=$1 AND case_id=$2 AND closed_at IS NULL",&[&actor.org,&id,&input.snapshot_at]).await?!=1{return Err(Fault::conflict())}
        tx.execute("UPDATE desk.cases SET mitigation='verified_absent_on_checked_surface',state='impact_review',verified_at=$3 WHERE org_id=$1 AND case_id=$2",&[&actor.org,&id,&input.snapshot_at]).await?;
    } else if row.needs_recheck && outcome == "absent" {
        tx.execute("UPDATE desk.occurrences SET closed_at=$3 WHERE org_id=$1 AND case_id=$2 AND closed_at IS NULL",&[&actor.org,&id,&input.snapshot_at]).await?;
    } else if row.needs_recheck && outcome == "present" {
        let open=tx.query_opt("SELECT 1 FROM desk.occurrences WHERE org_id=$1 AND case_id=$2 AND closed_at IS NULL",&[&actor.org,&id]).await?.is_some();
        if !open {
            let observed:Uuid=tx.query_one("INSERT INTO desk.observations(org_id,asset_id,connection_id,policy_version,assertion,source_time_raw,event_at,time_precision,collected_at,ingested_at,details)
                VALUES($1,$2,$3,$4,'forwarder_present',$5,$6,'millisecond',$7,$8,$9) RETURNING observation_id",&[&actor.org,&asset,&conn,&policy,&utc(input.snapshot_at),&input.snapshot_at,&input.collected_at,&now,&evidence]).await?.get(0);
            tx.execute(
                "INSERT INTO desk.case_evidence VALUES($1,$2,$3,$4)",
                &[&actor.org, &asset, &id, &observed],
            )
            .await?;
            tx.execute("INSERT INTO desk.occurrences(org_id,asset_id,case_id,creation_id,opened_at) VALUES($1,$2,$3,$4,$5)",&[&actor.org,&asset,&id,&observed,&input.snapshot_at]).await?;
            tx.execute("UPDATE desk.cases SET state='triage',reopened=true,mitigation='unverified',rule_authorization='unknown',reported_at=NULL,verified_at=NULL,offered_to=NULL WHERE org_id=$1 AND case_id=$2",&[&actor.org,&id]).await?;
        }
    }
    if row.needs_recheck && matches!(outcome, "present" | "absent") {
        tx.execute(
            "UPDATE desk.cases SET needs_recheck=false WHERE org_id=$1 AND case_id=$2",
            &[&actor.org, &id],
        )
        .await?;
    }
    let version = bump(tx, actor, id).await?;
    let mut summary = json!({"outcome":outcome,"reason":reason});
    if input.checked_asset == asset {
        summary["evidence_ref"] = json!(input.evidence_ref)
    }
    event(tx, actor, id, version, "verification", now, summary).await?;
    tx.execute("INSERT INTO desk.verifications(org_id,asset_id,case_id,version,checked_asset,verifier,outcome,reason,evidence)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)",&[&actor.org,&asset,&id,&version,&input.checked_asset,&actor.id,&outcome,&reason,&evidence]).await?;
    Ok(json!({"id":id,"version":version,"outcome":outcome,"reason":reason}))
}
