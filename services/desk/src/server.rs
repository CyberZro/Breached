use crate::{
    App,
    auth::{self, Verifier},
    db::{self, Actor, AnyError, Fault, Result},
    exports, metrics, read, workflow,
};
use axum::{
    Extension, Json, Router,
    body::Body,
    extract::{DefaultBodyLimit, Path, Query, State, rejection::JsonRejection},
    http::{HeaderValue, StatusCode},
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::Value;
use std::{net::SocketAddr, path::PathBuf, sync::Arc};
use tower_http::services::ServeDir;
use uuid::Uuid;
type Input<T> = std::result::Result<Json<T>, JsonRejection>;
fn body<T>(v: Input<T>) -> Result<T> {
    Ok(v.map_err(|_| Fault::invalid())?.0)
}
#[derive(Deserialize)]
struct Pagination {
    after: Option<Uuid>,
}
macro_rules! transaction {
    ($app:expr,$actor:expr,$mode:expr,|$tx:ident| $work:expr) => {{
        let mut conn = $app.pool.get().await?;
        let $tx = conn.transaction().await?;
        if $mode {
            $tx.batch_execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                .await?;
        }
        db::context(&$tx, $actor.org, $actor.id).await?;
        let value = $work.await?;
        $tx.commit().await?;
        Ok(Json(value))
    }};
}
async fn me(State(s): State<App>, Extension(a): Extension<Actor>) -> Result<Json<Value>> {
    transaction!(s, a, true, |tx| read::me(
        &tx,
        &a,
        s.fixture_clock.is_some()
    ))
}
async fn queue(
    State(s): State<App>,
    Extension(a): Extension<Actor>,
    Query(p): Query<Pagination>,
) -> Result<Json<Value>> {
    transaction!(s, a, true, |tx| read::queue(&tx, &a, p.after))
}
async fn detail(
    State(s): State<App>,
    Extension(a): Extension<Actor>,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>> {
    transaction!(s, a, true, |tx| read::detail(&tx, &a, id))
}
async fn intake(
    State(s): State<App>,
    Extension(a): Extension<Actor>,
    data: Input<workflow::Intake>,
) -> Result<Json<Value>> {
    let v = body(data)?;
    transaction!(s, a, false, |tx| workflow::ingest(
        &tx,
        &a,
        v,
        s.now()?,
        s.fixture_clock.is_some()
    ))
}
async fn action(
    State(s): State<App>,
    Extension(a): Extension<Actor>,
    Path(id): Path<Uuid>,
    data: Input<workflow::Action>,
) -> Result<Json<Value>> {
    let v = body(data)?;
    transaction!(s, a, false, |tx| workflow::act(&tx, &a, id, v, s.now()?))
}
async fn verify(
    State(s): State<App>,
    Extension(a): Extension<Actor>,
    Path(id): Path<Uuid>,
    data: Input<workflow::Check>,
) -> Result<Json<Value>> {
    let v = body(data)?;
    transaction!(s, a, false, |tx| workflow::verify(&tx, &a, id, v, s.now()?))
}
async fn enqueue(
    State(s): State<App>,
    Extension(a): Extension<Actor>,
    data: Input<exports::Request>,
) -> Result<Json<Value>> {
    let v = body(data)?;
    transaction!(s, a, true, |tx| exports::enqueue(&tx, &a, v))
}
async fn job(
    State(s): State<App>,
    Extension(a): Extension<Actor>,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>> {
    transaction!(s, a, false, |tx| exports::get(&tx, &a, id, false))
}
async fn download(
    State(s): State<App>,
    Extension(a): Extension<Actor>,
    Path(id): Path<Uuid>,
) -> Result<Response> {
    let data: Result<Json<Value>> = transaction!(s, a, false, |tx| exports::get(&tx, &a, id, true));
    let Json(data) = data?;
    let kind = if data["format"] == "executive" {
        "executive"
    } else {
        "technical"
    };
    let mut res = Response::new(Body::from(
        serde_json::to_vec_pretty(&data).map_err(|_| Fault::invalid())?,
    ));
    res.headers_mut()
        .insert("content-type", HeaderValue::from_static("application/json"));
    res.headers_mut().insert(
        "content-disposition",
        format!("attachment; filename=\"breach-desk-{kind}.json\"")
            .parse()
            .unwrap(),
    );
    Ok(res)
}
pub async fn serve(
    verifier: Verifier,
    test_time: Option<crate::EvidenceClock>,
) -> std::result::Result<(), AnyError> {
    if std::env::var("AI_ENABLED").as_deref() != Ok("false") {
        return Err("AI_ENABLED=false is required for Phase 1".into());
    }
    let addr: SocketAddr = std::env::var("DESK_LISTEN")?.parse()?;
    if !addr.ip().is_loopback() {
        return Err("loopback listener required".into());
    }
    let origin = std::env::var("DESK_ORIGIN")?;
    let uri: axum::http::Uri = origin.parse()?;
    if uri.authority().is_none()
        || !matches!(uri.scheme_str(), Some("http" | "https"))
        || uri.path() != "/"
        || uri.query().is_some()
    {
        return Err("invalid application origin".into());
    }
    let root = PathBuf::from(std::env::var("DESK_WEB")?).canonicalize()?;
    let hashes: Vec<String> =
        serde_json::from_slice(&std::fs::read(root.join("script-hashes.json"))?)?;
    if hashes.is_empty()
        || hashes.iter().any(|s| {
            !s.starts_with("sha256-")
                || !s[7..]
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
        })
    {
        return Err("invalid static build hash manifest".into());
    }
    let script = hashes
        .iter()
        .map(|x| format!("'{x}'"))
        .collect::<Vec<_>>()
        .join(" ");
    let csp=format!("default-src 'none'; script-src 'self' {script}; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'").parse()?;
    let pool = db::pool()?;
    db::runtime_role(&pool, "bz_api").await?;
    let app = App {
        pool,
        authority: Arc::new(
            uri.authority()
                .ok_or("missing origin authority")?
                .to_string(),
        ),
        verifier,
        origin: Arc::new(origin),
        fixture_clock: test_time,
        csp,
    };
    let api = Router::new()
        .route("/me", get(me))
        .route("/queue", get(queue))
        .route("/intake", post(intake))
        .route("/cases/{id}", get(detail))
        .route("/cases/{id}/actions", post(action))
        .route("/cases/{id}/verifications", post(verify))
        .route("/exports", post(enqueue))
        .route("/exports/{id}", get(download))
        .route("/jobs/{id}", get(job))
        .fallback(|| async {
            (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({"error":"unavailable"})),
            )
                .into_response()
        });
    let mut routes = Router::new()
        .nest("/api/v1", api)
        .fallback_service(ServeDir::new(root))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .layer(middleware::from_fn_with_state(app.clone(), auth::guard))
        .with_state(app);
    let listener = tokio::net::TcpListener::bind(addr).await?;
    if let Some(path) = std::env::var_os("DESK_METRICS_SOCKET") {
        let state = Arc::new(metrics::Metrics::default());
        metrics::start(std::path::Path::new(&path), state.clone())?;
        routes = routes.layer(middleware::from_fn_with_state(state, metrics::measure));
    }
    eprintln!("origin ready");
    axum::serve(listener, routes).await?;
    Ok(())
}
