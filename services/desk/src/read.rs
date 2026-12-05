use crate::db::{Actor, Fault, Result, json_rows};
use serde_json::{Value, json};
use tokio_postgres::Transaction;
use uuid::Uuid;

pub async fn me(tx: &Transaction<'_>, a: &Actor, synthetic: bool) -> Result<Value> {
    let rows=tx.query("SELECT jsonb_build_object('id',x.asset_id,'label',x.display_value,'can_act',desk.permitted(x.org_id,x.asset_id,'act_on_case'),'can_record',desk.can_record(x.org_id,x.asset_id),
      'sources',coalesce((SELECT jsonb_agg(jsonb_build_object('connection',s.connection_id,'policy',s.policy_version,'family',s.family,'intake',s.intake,'recheck',s.recheck) ORDER BY s.connection_id,s.policy_version)
      FROM desk.source_scopes s WHERE (s.org_id,s.asset_id)=(x.org_id,x.asset_id)),'[]'::jsonb))
      FROM desk.assets x WHERE x.org_id=$1 AND x.kind='mailbox' ORDER BY x.display_value",&[&a.org]).await?;
    Ok(
        json!({"id":a.id,"organization":a.org,"label":a.label,"assets":json_rows(rows),"data_mode":if synthetic{"synthetic"}else{"manual"},"ai_enabled":false}),
    )
}
// Queue and case detail project the same scoped facts. Legacy rows remain inspectable.
const SUMMARY: &str = "SELECT jsonb_build_object(
    'id',c.case_id, 'asset_id',c.asset_id, 'mailbox',x.display_value,
    'version',c.version, 'state',c.state, 'workflow_ready',c.workflow_ready,
    'authorization',c.rule_authorization, 'mitigation',c.mitigation,
    'owner',c.accepted_owner, 'offered_to',c.offered_to,
    'reported_at',desk.utc(c.reported_at), 'verified_at',desk.utc(c.verified_at), 'updated_at',desk.utc(c.updated_at),
    'owner_label',(SELECT r.label FROM desk.responders(c.org_id,c.asset_id) r WHERE r.principal_id=c.accepted_owner),
    'can_view_evidence',desk.permitted(c.org_id,c.asset_id,'view_evidence'),
    'can_act',c.workflow_ready AND desk.can_record(c.org_id,c.asset_id),
    'can_export',EXISTS(SELECT 1 FROM desk.case_rules r WHERE (r.org_id,r.case_id)=(c.org_id,c.case_id)
        AND desk.can_export(c.org_id,c.asset_id,nullif(current_setting('desk.principal_id',true),'')::uuid,r.connection_id,r.policy_version)),
    'reopened',c.reopened, 'needs_recheck',c.needs_recheck,
    'message_impact','unknown', 'actor_attribution','unknown', 'other_forwarding_mechanisms','unknown'
 ) AS summary, c.asset_id FROM desk.cases c JOIN desk.assets x USING(org_id,asset_id)";
pub async fn queue(tx: &Transaction<'_>, a: &Actor, after: Option<Uuid>) -> Result<Value> {
    let sql = format!(
        "{SUMMARY} WHERE c.org_id=$1 AND ($2::uuid IS NULL OR c.case_id>$2) ORDER BY c.case_id LIMIT 51"
    );
    let mut items = json_rows(tx.query(&sql, &[&a.org, &after]).await?);
    let more = items.len() > 50;
    items.truncate(50);
    let cursor = if more {
        items.last().map(|x| x["id"].clone())
    } else {
        None
    };
    Ok(json!({"cases":items,"next_cursor":cursor}))
}
pub async fn detail(tx: &Transaction<'_>, a: &Actor, id: Uuid) -> Result<Value> {
    let row = tx
        .query_opt(
            &format!("{SUMMARY} WHERE c.org_id=$1 AND c.case_id=$2"),
            &[&a.org, &id],
        )
        .await?
        .ok_or_else(Fault::hidden)?;
    let mut v: Value = row.get("summary");
    if v["can_view_evidence"] != true {
        return Ok(v);
    }
    let keys: &[&(dyn tokio_postgres::types::ToSql + Sync)] = &[&a.org, &id];
    let rule=tx.query_opt("SELECT destination,connection_id,policy_version FROM desk.case_rules WHERE org_id=$1 AND case_id=$2",keys).await?;
    if let Some(rule) = rule {
        v["destination"] = json!(rule.get::<_, String>(0));
        v["connection"] = json!(rule.get::<_, Uuid>(1));
        v["policy"] = json!(rule.get::<_, String>(2));
    }
    v["observations"]=json!(json_rows(tx.query("SELECT jsonb_build_object('id',o.observation_id,'kind',o.assertion,'source_key',o.source_event_key,'event_at',desk.utc(o.event_at),'collected_at',desk.utc(o.collected_at),'ingested_at',desk.utc(o.ingested_at),'policy',o.policy_version,'details',o.details)
      FROM desk.case_evidence l JOIN desk.observations o USING(org_id,asset_id,observation_id) WHERE l.org_id=$1 AND l.case_id=$2 ORDER BY o.collected_at,o.observation_id",keys).await?));
    v["occurrences"]=json!(json_rows(tx.query("SELECT jsonb_build_object('id',occurrence_id,'creation_id',creation_id,'opened_at',desk.utc(opened_at),'closed_at',desk.utc(closed_at)) FROM desk.occurrences WHERE org_id=$1 AND case_id=$2 ORDER BY opened_at,occurrence_id",keys).await?));
    v["timeline"]=json!(json_rows(tx.query("SELECT jsonb_build_object('version',version,'kind',kind,'principal',principal_id,'at',desk.utc(happened_at),'recorded_at',desk.utc(recorded_at),'details',details) FROM desk.case_events WHERE org_id=$1 AND case_id=$2 ORDER BY version",keys).await?));
    v["verifications"]=json!(json_rows(tx.query("SELECT jsonb_build_object('version',version,'checked_asset',checked_asset,'verifier',verifier,'outcome',outcome,'reason',reason,'evidence',evidence) FROM desk.verifications WHERE org_id=$1 AND case_id=$2 ORDER BY version",keys).await?));
    v["revisions"]=json!(json_rows(tx.query("SELECT jsonb_build_object('id',r.revision_id,'observation',r.observation_id,'recorded_at',desk.utc(r.recorded_at),'proposed',r.proposed)
      FROM desk.observation_revisions r JOIN desk.case_evidence l USING(org_id,asset_id,observation_id)
      WHERE l.org_id=$1 AND l.case_id=$2 ORDER BY r.recorded_at,r.revision_id",keys).await?));
    v["responders"]=json!(json_rows(tx.query("SELECT jsonb_build_object('id',principal_id,'label',label) FROM desk.responders($1,$2) ORDER BY label,principal_id",&[&a.org,&row.get::<_,Uuid>("asset_id")]).await?));
    Ok(v)
}
