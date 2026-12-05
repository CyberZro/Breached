#[tokio::main]
async fn main() -> Result<(), breach_desk::db::AnyError> {
    if std::env::var("AI_ENABLED").as_deref() != Ok("false") {
        return Err("AI_ENABLED=false is required".into());
    }
    let pool = breach_desk::db::pool()?;
    breach_desk::db::runtime_role(&pool, "bz_worker").await?;
    loop {
        match breach_desk::exports::run_one(&pool).await {
            Ok(true) => continue,
            Ok(false) => {}
            Err(e) => eprintln!("worker job deferred ({})", e.1),
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}
