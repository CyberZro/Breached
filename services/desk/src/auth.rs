use crate::{
    App,
    db::{Actor, AnyError, Fault, Result},
};
use axum::{
    extract::{Request, State},
    http::{HeaderValue, Method},
    middleware::Next,
    response::{IntoResponse, Response},
};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};
use serde::Deserialize;
use std::sync::Arc;
use uuid::Uuid;

#[derive(Clone)]
pub struct Verifier {
    key: Arc<DecodingKey>,
    checks: Validation,
}
#[derive(Deserialize)]
struct Claims {
    iss: String,
    sub: String,
}
impl Verifier {
    pub fn rsa(issuer: &str, audience: &str, pem: &[u8]) -> std::result::Result<Self, AnyError> {
        if audience.trim().is_empty() {
            return Err("empty application audience".into());
        }
        let mut checks = Validation::new(Algorithm::RS256);
        checks.set_issuer(&[issuer]);
        checks.set_audience(&[audience]);
        checks.set_required_spec_claims(&["iss", "sub", "aud", "exp"]);
        checks.validate_nbf = true;
        checks.leeway = 0;
        Ok(Self {
            key: Arc::new(DecodingKey::from_rsa_pem(pem)?),
            checks,
        })
    }
    pub fn release() -> std::result::Result<Self, AnyError> {
        let issuer = std::env::var("ACCESS_ISSUER")?;
        let team = issuer
            .strip_prefix("https://")
            .and_then(|s| s.strip_suffix(".cloudflareaccess.com"))
            .unwrap_or("");
        if team.is_empty()
            || !team
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err("a Cloudflare team issuer is required".into());
        }
        Self::rsa(
            &issuer,
            &std::env::var("ACCESS_AUDIENCE")?,
            &std::fs::read(std::env::var("ACCESS_PUBLIC_KEY_FILE")?)?,
        )
    }
}
async fn authorize(app: &App, method: &Method, headers: &axum::http::HeaderMap) -> Result<Actor> {
    if !matches!(*method, Method::GET | Method::HEAD)
        && headers.get("origin").and_then(|h| h.to_str().ok()) != Some(app.origin.as_str())
    {
        return Err(Fault::denied());
    }
    let raw = headers
        .get("cf-access-jwt-assertion")
        .and_then(|h| h.to_str().ok())
        .ok_or_else(Fault::auth)?;
    let claims = decode::<Claims>(raw, &app.verifier.key, &app.verifier.checks)
        .map_err(|_| Fault::auth())?
        .claims;
    let org = headers
        .get("x-desk-organization")
        .map(|h| {
            h.to_str()
                .ok()
                .and_then(|s| Uuid::parse_str(s).ok())
                .ok_or_else(Fault::denied)
        })
        .transpose()?;
    let db = app.pool.get().await?;
    let rows = db
        .query(
            "SELECT * FROM desk.resolve_operator($1,$2,$3)",
            &[&claims.iss, &claims.sub, &org],
        )
        .await?;
    if rows.len() != 1 {
        return Err(Fault::denied());
    }
    Ok(Actor {
        org: rows[0].get(0),
        id: rows[0].get(1),
        label: rows[0].get(2),
    })
}
pub(crate) async fn guard(State(app): State<App>, mut req: Request, next: Next) -> Response {
    let auth = authorize(&app, req.method(), req.headers()).await;
    let mut response = match auth {
        Ok(actor) => {
            req.extensions_mut().insert(actor);
            next.run(req).await
        }
        Err(e) => e.into_response(),
    };
    let headers = response.headers_mut();
    headers.insert(
        "cache-control",
        HeaderValue::from_static("private, no-store"),
    );
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert("content-security-policy", app.csp.clone());
    response
}
