#[tokio::main]
async fn main() -> Result<(), breach_desk::db::AnyError> {
    breach_desk::server::serve(breach_desk::auth::Verifier::release()?, None).await
}
