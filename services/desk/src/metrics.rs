use crate::db::AnyError;
use axum::{
    Router,
    extract::{Request, State},
    http::header,
    middleware::Next,
    response::Response,
    routing::get,
};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::Instant,
};
use tokio::net::UnixListener;

const BOUNDS_MS: [u64; 5] = [10, 50, 100, 500, 1000];

#[derive(Default)]
pub(crate) struct Metrics {
    requests: AtomicU64,
    client_errors: AtomicU64,
    server_errors: AtomicU64,
    total_us: AtomicU64,
    buckets: [AtomicU64; BOUNDS_MS.len()],
}

pub(crate) async fn measure(
    State(metrics): State<Arc<Metrics>>,
    request: Request,
    next: Next,
) -> Response {
    let start = Instant::now();
    let response = next.run(request).await;
    let elapsed = start.elapsed().as_micros() as u64;
    for (bound, bucket) in BOUNDS_MS.into_iter().zip(&metrics.buckets) {
        if elapsed <= bound * 1000 {
            bucket.fetch_add(1, Relaxed);
        }
    }
    metrics.total_us.fetch_add(elapsed, Relaxed);
    metrics.requests.fetch_add(1, Relaxed);
    if response.status().is_client_error() {
        metrics.client_errors.fetch_add(1, Relaxed);
    }
    if response.status().is_server_error() {
        metrics.server_errors.fetch_add(1, Relaxed);
    }
    response
}

async fn snapshot(
    State(metrics): State<Arc<Metrics>>,
) -> ([(header::HeaderName, &'static str); 1], String) {
    use std::fmt::Write;
    let count = metrics.requests.load(Relaxed);
    let mut result = String::from("# TYPE breach_desk_http_duration_seconds histogram\n");
    for (bound, bucket) in BOUNDS_MS.into_iter().zip(&metrics.buckets) {
        let _ = writeln!(
            result,
            "breach_desk_http_duration_seconds_bucket{{le=\"{}\"}} {}",
            bound as f64 / 1000.0,
            bucket.load(Relaxed)
        );
    }
    let _ = writeln!(
        result,
        "breach_desk_http_duration_seconds_bucket{{le=\"+Inf\"}} {count}\nbreach_desk_http_duration_seconds_sum {}\nbreach_desk_http_duration_seconds_count {count}\nbreach_desk_http_errors_total{{class=\"4xx\"}} {}\nbreach_desk_http_errors_total{{class=\"5xx\"}} {}",
        metrics.total_us.load(Relaxed) as f64 / 1_000_000.0,
        metrics.client_errors.load(Relaxed),
        metrics.server_errors.load(Relaxed)
    );
    (
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
        result,
    )
}

pub(crate) fn start(path: &Path, metrics: Arc<Metrics>) -> Result<(), AnyError> {
    let parent = path.parent().ok_or("missing metrics socket directory")?;
    let mode = fs::metadata(parent)?.permissions().mode();
    if !path.is_absolute() || mode & 0o077 != 0 {
        return Err("metrics require an absolute Unix socket in a private directory".into());
    }
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    tokio::spawn(async move {
        let app = Router::new()
            .route("/metrics", get(snapshot))
            .with_state(metrics);
        if axum::serve(listener, app).await.is_err() {
            eprintln!("metrics listener stopped");
        }
    });
    Ok(())
}
