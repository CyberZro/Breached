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
use jsonwebtoken::{
    Algorithm, DecodingKey, Validation, decode, decode_header,
    jwk::{AlgorithmParameters, Jwk},
};
use serde::Deserialize;
use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime},
};
use uuid::Uuid;

#[derive(Clone)]
pub struct Verifier {
    keys: Arc<KeySource>,
    checks: Validation,
}
enum KeySource {
    Fixed(DecodingKey),
    Cloudflare { issuer: String, cache: PathBuf },
}

const CACHE_LIFETIME: Duration = Duration::from_secs(600);
const MAX_KEYSET_BYTES: u64 = 64 * 1024;

#[derive(Deserialize)]
struct Keyset {
    issuer: String,
    keys: Vec<Jwk>,
}

#[derive(Deserialize)]
struct Claims {
    iss: String,
    sub: String,
    exp: u64,
    iat: Option<u64>,
}
impl Verifier {
    fn new(issuer: &str, audience: &str, keys: KeySource) -> std::result::Result<Self, AnyError> {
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
            keys: Arc::new(keys),
            checks,
        })
    }
    pub fn rsa(issuer: &str, audience: &str, pem: &[u8]) -> std::result::Result<Self, AnyError> {
        Self::new(
            issuer,
            audience,
            KeySource::Fixed(DecodingKey::from_rsa_pem(pem)?),
        )
    }
    pub fn release() -> std::result::Result<Self, AnyError> {
        let issuer = std::env::var("ACCESS_ISSUER")?;
        let team = issuer
            .strip_prefix("https://")
            .and_then(|s| s.strip_suffix(".cloudflareaccess.com"))
            .unwrap_or("");
        if team.is_empty()
            || team.len() > 63
            || team.starts_with('-')
            || team.ends_with('-')
            || !team
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err("a Cloudflare team issuer is required".into());
        }
        Self::new(
            &issuer,
            &std::env::var("ACCESS_AUDIENCE")?,
            KeySource::Cloudflare {
                issuer: issuer.clone(),
                cache: std::env::var("ACCESS_KEYSET_FILE")?.into(),
            },
        )
    }

    fn claims(&self, token: &str) -> Result<Claims> {
        let claims = match self.keys.as_ref() {
            KeySource::Fixed(key) => decode::<Claims>(token, key, &self.checks),
            KeySource::Cloudflare { issuer, cache } => {
                let header = decode_header(token).map_err(|_| Fault::auth())?;
                let kid = header
                    .kid
                    .filter(|s| !s.is_empty() && s.len() <= 128)
                    .ok_or_else(Fault::auth)?;
                if header.alg != Algorithm::RS256 {
                    return Err(Fault::auth());
                }
                let key = cloudflare_key(cache, issuer, &kid)?;
                decode::<Claims>(token, &key, &self.checks)
            }
        }
        .map_err(|_| Fault::auth())?
        .claims;
        let now = jsonwebtoken::get_current_timestamp();
        if claims.sub.trim().is_empty()
            || claims.exp <= now
            || claims.iat.is_some_and(|iat| iat > now || iat > claims.exp)
        {
            return Err(Fault::auth());
        }
        Ok(claims)
    }
}

fn cloudflare_key(path: &Path, issuer: &str, kid: &str) -> Result<DecodingKey> {
    let unavailable = || {
        Fault(
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "access_keys_unavailable",
        )
    };
    let file = File::open(path).map_err(|_| unavailable())?;
    let meta = file.metadata().map_err(|_| unavailable())?;
    let age = SystemTime::now()
        .duration_since(meta.modified().map_err(|_| unavailable())?)
        .map_err(|_| unavailable())?;
    if !meta.is_file() || age >= CACHE_LIFETIME || meta.len() > MAX_KEYSET_BYTES {
        return Err(unavailable());
    }
    let mut data = Vec::new();
    file.take(MAX_KEYSET_BYTES + 1)
        .read_to_end(&mut data)
        .map_err(|_| unavailable())?;
    if data.len() as u64 > MAX_KEYSET_BYTES {
        return Err(unavailable());
    }
    let set: Keyset = serde_json::from_slice(&data).map_err(|_| unavailable())?;
    if set.issuer != issuer || set.keys.is_empty() || set.keys.len() > 16 {
        return Err(unavailable());
    }
    let mut matches = set
        .keys
        .iter()
        .filter(|key| key.common.key_id.as_deref() == Some(kid));
    let jwk = matches.next().ok_or_else(Fault::auth)?;
    if matches.next().is_some() || !matches!(jwk.algorithm, AlgorithmParameters::RSA(_)) {
        return Err(unavailable());
    }
    DecodingKey::from_jwk(jwk).map_err(|_| unavailable())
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
    let claims = app.verifier.claims(raw)?;
    if app.fixture_clock.is_none()
        && headers.get("host").and_then(|h| h.to_str().ok()) != Some(app.authority.as_str())
    {
        return Err(Fault::denied());
    }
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
