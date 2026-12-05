//! Case management and scoped evidence for Breach Desk.
pub mod auth;
pub mod db;
pub mod exports;
mod metrics;
mod read;
pub mod server;
mod workflow;
#[derive(Clone)]
struct App {
    pool: deadpool_postgres::Pool,
    origin: std::sync::Arc<String>,
    authority: std::sync::Arc<String>,
    verifier: auth::Verifier,
    fixture_clock: Option<EvidenceClock>,
    csp: axum::http::HeaderValue,
}
impl App {
    fn now(&self) -> db::Result<time::OffsetDateTime> {
        self.fixture_clock
            .as_ref()
            .map_or_else(|| Ok(time::OffsetDateTime::now_utc()), |clock| clock())
    }
}
pub type EvidenceClock = std::sync::Arc<dyn Fn() -> db::Result<time::OffsetDateTime> + Send + Sync>;
