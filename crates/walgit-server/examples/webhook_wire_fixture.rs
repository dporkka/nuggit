#[path = "../src/webhook_batch.rs"]
mod webhook_batch;
#[path = "../src/webhook_delivery.rs"]
mod webhook_delivery;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let url = std::env::args().nth(1).expect("loopback fixture URL");
    let target = reqwest::Url::parse(&url)?;
    anyhow::ensure!(
        target.scheme() == "http"
            && target.host_str() == Some("127.0.0.1")
            && target.port().is_some()
            && target.username().is_empty()
            && target.password().is_none()
            && target.query().is_none()
            && target.fragment().is_none(),
        "fixture requires an explicit loopback HTTP address"
    );
    let sink = webhook_delivery::WebhookDelivery::new(url, Some("fixture-wire-secret".into()));
    let events: Vec<_> = (1..=3).map(|seq| serde_json::json!({
        "action":"update", "ref_type":"branch", "ref_name":format!("refs/heads/fixture-{seq}"),
        "old":"1".repeat(40), "new":"2".repeat(40),
        "pusher":"x".repeat(6*1024*1024), "correlation_id":"fixture",
        "repo":"acme/wire",
        "_walgit":{"schema_version":1,"seq":seq.to_string(),"entry_kind":"push","request_id":"fixture"}
    })).collect();
    anyhow::ensure!(
        sink.deliver(&events).await.is_err(),
        "lost acknowledgement should fail delivery"
    );
    sink.deliver(&events).await?;
    println!("bounded Rust HTTP delivery and retry completed");
    Ok(())
}
