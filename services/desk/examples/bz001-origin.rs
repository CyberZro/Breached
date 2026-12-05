//! Explicit integration-test target. The release entry point has no fixture issuer or clock.
#[tokio::main]
async fn main() -> Result<(), breach_desk::db::AnyError> {
    let pem = std::fs::read(std::env::var("TEST_PUBLIC_KEY")?)?;
    let verifier = breach_desk::auth::Verifier::rsa("https://issuer.example.test", "bz001", &pem)?;
    let path = std::env::var("TEST_CLOCK_FILE")?;
    let clock = std::sync::Arc::new(move || {
        std::fs::read_to_string(&path)
            .ok()
            .and_then(|s| {
                time::OffsetDateTime::parse(
                    s.trim(),
                    &time::format_description::well_known::Rfc3339,
                )
                .ok()
            })
            .ok_or_else(breach_desk::db::Fault::invalid)
    });
    breach_desk::server::serve(verifier, Some(clock)).await
}
