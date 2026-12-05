use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use deadpool_postgres::{Manager, Pool};
use serde_json::{Value, json};
use time::{OffsetDateTime, UtcOffset, macros::format_description};
use tokio_postgres::{NoTls, Transaction};
use uuid::Uuid;

pub type Result<T> = std::result::Result<T, Fault>;
#[derive(Debug)]
pub struct Fault(pub StatusCode, pub &'static str);
impl Fault {
    pub fn invalid() -> Self {
        Self(StatusCode::UNPROCESSABLE_ENTITY, "invalid_evidence")
    }
    pub fn denied() -> Self {
        Self(StatusCode::FORBIDDEN, "permission_denied")
    }
    pub fn hidden() -> Self {
        Self(StatusCode::NOT_FOUND, "unavailable")
    }
    pub fn conflict() -> Self {
        Self(StatusCode::CONFLICT, "version_conflict")
    }
    pub fn auth() -> Self {
        Self(StatusCode::UNAUTHORIZED, "invalid_assertion")
    }
}
impl IntoResponse for Fault {
    fn into_response(self) -> Response {
        (self.0, Json(json!({"error":self.1}))).into_response()
    }
}
impl From<tokio_postgres::Error> for Fault {
    fn from(e: tokio_postgres::Error) -> Self {
        let code = e.code().map(|c| c.code()).unwrap_or("connection");
        eprintln!("database operation failed ({code})");
        match code {
            "42501" => Self::denied(),
            "40001" | "40P01" | "23505" => Self::conflict(),
            "23503" | "23514" => Self::invalid(),
            _ => Self(StatusCode::SERVICE_UNAVAILABLE, "database_unavailable"),
        }
    }
}
impl From<deadpool_postgres::PoolError> for Fault {
    fn from(_: deadpool_postgres::PoolError) -> Self {
        Self(StatusCode::SERVICE_UNAVAILABLE, "database_unavailable")
    }
}
pub type AnyError = Box<dyn std::error::Error + Send + Sync>;
pub fn pool() -> std::result::Result<Pool, AnyError> {
    let config: tokio_postgres::Config = std::env::var("DESK_DATABASE")?.parse()?;
    if config.get_hosts().is_empty()
        || !config
            .get_hosts()
            .iter()
            .all(|h| matches!(h, tokio_postgres::config::Host::Unix(_)))
    {
        return Err("Phase 1 requires a local database socket".into());
    }
    Ok(Pool::builder(Manager::new(config, NoTls))
        .max_size(12)
        .build()?)
}
#[derive(Clone)]
pub struct Actor {
    pub org: Uuid,
    pub id: Uuid,
    pub label: String,
}
pub async fn context(tx: &Transaction<'_>, org: Uuid, principal: Uuid) -> Result<()> {
    tx.query_one(
        "SELECT set_config('desk.org_id',$1,true),set_config('desk.principal_id',$2,true)",
        &[&org.to_string(), &principal.to_string()],
    )
    .await?;
    Ok(())
}
pub async fn permitted(tx: &Transaction<'_>, a: &Actor, asset: Uuid, action: &str) -> Result<bool> {
    Ok(tx
        .query_one(
            "SELECT desk.permitted($1,$2,$3)",
            &[&a.org, &asset, &action],
        )
        .await?
        .get(0))
}
pub fn utc(t: OffsetDateTime) -> String {
    t.to_offset(UtcOffset::UTC)
        .format(format_description!(
            "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]Z"
        ))
        .expect("UTC date format")
}
pub fn reference(s: &str) -> Result<()> {
    if s.trim() != s || s.is_empty() || s.len() > 240 || s.chars().any(char::is_control) {
        return Err(Fault::invalid());
    }
    Ok(())
}
pub fn millis(t: OffsetDateTime) -> Result<()> {
    if !t.nanosecond().is_multiple_of(1_000_000) {
        return Err(Fault::invalid());
    }
    Ok(())
}
pub fn address(s: &str) -> Result<String> {
    let (local, domain) = s.split_once('@').ok_or_else(Fault::invalid)?;
    if s.len() > 254
        || local.is_empty()
        || local.len() > 64
        || domain.is_empty()
        || domain.contains('@')
        || s.chars().any(|c| c.is_whitespace() || c.is_control())
        || !domain.is_ascii()
    {
        return Err(Fault::invalid());
    }
    Ok(format!("{local}@{}", domain.to_ascii_lowercase()))
}
pub fn json_rows(rows: Vec<tokio_postgres::Row>) -> Vec<Value> {
    rows.into_iter().map(|r| r.get(0)).collect()
}
pub async fn runtime_role(pool: &Pool, role: &str) -> std::result::Result<(), AnyError> {
    let db = pool.get().await?;
    let ok:bool=db.query_one("SELECT pg_has_role(current_user,$1::text,'USAGE') AND NOT pg_has_role(current_user,'bz_migrator','MEMBER')
        AND NOT pg_has_role(current_user,'bz_policy','MEMBER') AND NOT (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication)
        FROM pg_roles WHERE rolname=current_user",&[&role]).await?.get(0);
    if !ok {
        return Err("incorrect runtime database role".into());
    }
    Ok(())
}
