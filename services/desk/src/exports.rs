use crate::{
    db::{self, Actor, Fault, Result},
    read,
};
use deadpool_postgres::Pool;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio_postgres::Transaction;
use uuid::Uuid;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    case_id: Uuid,
    format: String,
    request_key: Uuid,
    expected_version: i64,
}
pub async fn enqueue(tx: &Transaction<'_>, a: &Actor, i: Request) -> Result<Value> {
    if !matches!(i.format.as_str(), "technical" | "executive") {
        return Err(Fault::invalid());
    }
    let mut view = read::detail(tx, a, i.case_id).await?;
    if view["can_view_evidence"] != true || view["can_export"] != true {
        return Err(Fault::denied());
    }
    if let Some(old)=tx.query_opt("SELECT export_id,case_id,format FROM desk.export_jobs WHERE org_id=$1 AND requester=$2 AND request_key=$3",&[&a.org,&a.id,&i.request_key]).await?{
        if old.get::<_,Uuid>(1)!=i.case_id||old.get::<_,String>(2)!=i.format{return Err(Fault::conflict())}
        return Ok(json!({"id":old.get::<_,Uuid>(0)}))
    }
    if view["version"].as_i64() != Some(i.expected_version) {
        return Err(Fault::conflict());
    }
    let case_asset = view["asset_id"].clone();
    if let Some(checks) = view["verifications"].as_array_mut() {
        checks.retain(|check| check["checked_asset"] == case_asset)
    }
    let asset =
        serde_json::from_value::<Uuid>(view["asset_id"].clone()).map_err(|_| Fault::invalid())?;
    let conn =
        serde_json::from_value::<Uuid>(view["connection"].clone()).map_err(|_| Fault::invalid())?;
    let policy = view["policy"].as_str().ok_or_else(Fault::invalid)?;
    let snapshot = snapshot_for(&view, &i.format)?;
    let id:Uuid=tx.query_one("INSERT INTO desk.export_jobs(org_id,asset_id,case_id,requester,request_key,format,connection_id,policy_version,snapshot)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING export_id",
        &[&a.org,&asset,&i.case_id,&a.id,&i.request_key,&i.format,&conn,&policy,&snapshot]).await?.get(0);
    Ok(json!({"id":id}))
}
fn snapshot_for(view: &Value, format: &str) -> Result<Value> {
    if !matches!(
        view["authorization"].as_str(),
        Some("unknown" | "owner_reports_unauthorized")
    ) || !matches!(
        view["mitigation"].as_str(),
        Some("unverified" | "reported_pending_verification" | "verified_absent_on_checked_surface")
    ) || [
        "message_impact",
        "actor_attribution",
        "other_forwarding_mechanisms",
    ]
    .iter()
    .any(|key| view[*key] != "unknown")
        || view["version"].as_i64().is_none_or(|v| v <= 0)
    {
        return Err(Fault::invalid());
    }
    let mut snapshot = json!({});
    for key in [
        "version",
        "authorization",
        "mitigation",
        "message_impact",
        "actor_attribution",
        "other_forwarding_mechanisms",
        "verified_at",
    ] {
        snapshot[key] = view.get(key).ok_or_else(Fault::invalid)?.clone();
    }
    let periods = view["occurrences"].as_array().ok_or_else(Fault::invalid)?;
    if format == "technical" {
        for key in [
            "id",
            "mailbox",
            "destination",
            "owner",
            "observations",
            "timeline",
            "verifications",
            "occurrences",
        ] {
            snapshot[key] = view.get(key).ok_or_else(Fault::invalid)?.clone();
        }
    } else {
        snapshot["occurrences"] = json!(
            periods
                .iter()
                .map(|p| json!({"closed_at":p["closed_at"]}))
                .collect::<Vec<_>>()
        );
    }
    Ok(snapshot)
}

fn render(view: &Value, format: &str) -> Value {
    let periods = view["occurrences"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let facts = json!({"observed":"forwarder_created","case_version":view["version"],"authorization":view["authorization"],
        "mitigation":view["mitigation"],"message_impact":view["message_impact"],"actor_attribution":view["actor_attribution"],
        "other_forwarding_mechanisms":view["other_forwarding_mechanisms"],"verified_at":view["verified_at"],
        "occurrences":periods.len(),"active_occurrences":periods.iter().filter(|x|x["closed_at"].is_null()).count()});
    if format == "executive" {
        // Allowlisted, typed case facts only. Free text, references and all addresses stay outside this artifact.
        json!({"schema":1,"format":"executive","facts":facts,"open_question":"Whether any messages reached the destination is unknown."})
    } else {
        json!({"schema":1,"format":"technical","facts":facts,"case_id":view["id"],"mailbox":view["mailbox"],"destination":view["destination"],
          "accepted_owner":view["owner"],"observations":view["observations"],"timeline":view["timeline"],"verifications":view["verifications"],"occurrences":periods})
    }
}
pub async fn run_one(pool: &Pool) -> Result<bool> {
    let mut db = pool.get().await?;
    let Some(job) = db
        .query_opt("SELECT * FROM desk.claim_export()", &[])
        .await?
    else {
        return Ok(false);
    };
    let (org, actor, id, generation): (Uuid, Uuid, Uuid, i64) =
        (job.get(0), job.get(1), job.get(2), job.get(3));
    let tx = db.transaction().await?;
    db::context(&tx, org, actor).await?;
    let key: &[&(dyn tokio_postgres::types::ToSql + Sync)] = &[&org, &id, &generation];
    let row=tx.query_opt("SELECT format,snapshot FROM desk.export_jobs WHERE org_id=$1 AND export_id=$2 AND generation=$3 AND status='running' AND lease_until>statement_timestamp()",key).await?;
    if let Some(r) = row {
        let artifact = render(&r.get(1), r.get::<_, String>(0).as_str());
        let count=tx.execute("UPDATE desk.export_jobs SET artifact=$4,status='ready' WHERE org_id=$1 AND export_id=$2 AND generation=$3 AND status='running' AND lease_until>statement_timestamp()",
            &[&org,&id,&generation,&artifact]).await?;
        if count == 1 {
            tx.commit().await?;
            return Ok(true);
        }
    }
    tx.rollback().await?;
    db.query_one("SELECT desk.deny_export($1,$2,$3)", key)
        .await?;
    Ok(true)
}
pub async fn get(tx: &Transaction<'_>, a: &Actor, id: Uuid, download: bool) -> Result<Value> {
    let row=tx.query_opt("SELECT status,format,artifact FROM desk.export_jobs WHERE org_id=$1 AND export_id=$2 AND requester=$3",&[&a.org,&id,&a.id]).await?.ok_or_else(Fault::hidden)?;
    if download {
        row.get::<_, Option<Value>>(2).ok_or_else(Fault::conflict)
    } else {
        Ok(json!({"id":id,"status":row.get::<_,String>(0),"format":row.get::<_,String>(1)}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn case() -> Value {
        json!({"version":3,"authorization":"unknown","mitigation":"unverified","message_impact":"unknown","actor_attribution":"unknown","other_forwarding_mechanisms":"unknown","verified_at":null,"occurrences":[{"closed_at":null,"private":"restricted"}],"mailbox":"restricted","timeline":["restricted"]})
    }
    #[test]
    fn executive_job_retains_only_needed_facts() {
        let snapshot = snapshot_for(&case(), "executive").unwrap();
        assert!(!snapshot.to_string().contains("restricted"));
        assert_eq!(
            render(&snapshot, "executive")["facts"]["active_occurrences"],
            1
        );
    }
    #[test]
    fn invalid_summary_cannot_become_executive_prose() {
        let mut view = case();
        view["authorization"] = json!("unreviewed free text");
        assert!(snapshot_for(&view, "executive").is_err());
    }
}
