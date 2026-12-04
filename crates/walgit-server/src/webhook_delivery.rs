//! HTTP delivery of bounded, independently authenticated JSON arrays.
use super::webhook_batch::JsonArrayBatch;
use serde::Serialize;

pub(crate) const MAX_WEBHOOK_BODY_BYTES: usize = 10 * 1024 * 1024;

pub(crate) struct WebhookDelivery {
    url: String,
    secret: Option<Vec<u8>>,
    client: reqwest::Client,
}

impl WebhookDelivery {
    pub(crate) fn new(url: String, secret: Option<String>) -> Self {
        Self {
            url,
            secret: secret.map(|s| s.into_bytes()),
            client: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(10))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("reqwest client"),
        }
    }

    pub(crate) async fn deliver<T: Serialize + Sync>(&self, events: &[T]) -> anyhow::Result<()> {
        self.deliver_with_limit(events, MAX_WEBHOOK_BODY_BYTES)
            .await
    }

    async fn deliver_with_limit<T: Serialize + Sync>(
        &self,
        events: &[T],
        limit: usize,
    ) -> anyhow::Result<()> {
        let mut batch = JsonArrayBatch::new(limit).map_err(|e| anyhow::anyhow!(e))?;
        for event in events {
            let encoded = serde_json::to_vec(event)?;
            if let Some(body) = batch.push(&encoded).map_err(|e| anyhow::anyhow!(e))? {
                self.post(body).await?;
            }
        }
        if let Some(body) = batch.finish() {
            self.post(body).await?;
        }
        Ok(())
    }

    fn signature(secret: &[u8], body: &[u8]) -> String {
        use hmac::{Hmac, Mac};
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(secret).expect("hmac key");
        mac.update(body);
        format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
    }

    async fn post(&self, body: Vec<u8>) -> anyhow::Result<()> {
        use sha1::Digest;
        let delivery = hex::encode(sha1::Sha1::digest(&body));
        let mut req = self
            .client
            .post(&self.url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header("x-walgit-delivery", delivery);
        if let Some(secret) = &self.secret {
            req = req.header("x-walgit-signature", Self::signature(secret, &body));
        }
        let resp = req.body(body).send().await?;
        anyhow::ensure!(
            resp.status().is_success(),
            "webhook returned {}",
            resp.status()
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // One TCP connection per request: captures actual wire bytes and headers.
    async fn receive(listener: &tokio::net::TcpListener, status: &str) -> (String, Vec<u8>) {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        let end = loop {
            let mut buf = [0; 1024];
            let n = socket.read(&mut buf).await.unwrap();
            assert!(n > 0);
            bytes.extend_from_slice(&buf[..n]);
            if let Some(i) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
        };
        let headers = String::from_utf8(bytes[..end].to_vec()).unwrap();
        let len: usize = headers
            .lines()
            .find_map(|line| {
                let (key, value) = line.split_once(':')?;
                if key.eq_ignore_ascii_case("content-length") {
                    value.trim().parse().ok()
                } else {
                    None
                }
            })
            .unwrap();
        while bytes.len() < end + len {
            let mut buf = [0; 1024];
            let n = socket.read(&mut buf).await.unwrap();
            assert!(n > 0);
            bytes.extend_from_slice(&buf[..n]);
        }
        socket
            .write_all(
                format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        (headers, bytes[end..end + len].to_vec())
    }

    #[tokio::test]
    async fn partial_failure_replays_identical_signed_bodies() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/events", listener.local_addr().unwrap());
        let captured = Arc::new(Mutex::new(Vec::new()));
        let records = captured.clone();
        let server = tokio::spawn(async move {
            for status in ["200 OK", "503 Unavailable", "200 OK", "200 OK", "200 OK"] {
                let req = receive(&listener, status).await;
                records.lock().unwrap().push(req);
            }
        });
        let sink = WebhookDelivery::new(url, Some("fixture-secret".into()));
        let events = [11, 22, 33, 44, 55];
        assert!(sink.deliver_with_limit(&events, 7).await.is_err());
        sink.deliver_with_limit(&events, 7).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap();
        let got = captured.lock().unwrap();
        assert_eq!(got.len(), 5);
        for ((headers, body), expected) in got.iter().zip([
            b"[11,22]".as_slice(),
            b"[33,44]",
            b"[11,22]",
            b"[33,44]",
            b"[55]",
        ]) {
            assert_eq!(body, expected);
            use sha1::Digest;
            assert!(headers.to_ascii_lowercase().contains(&format!(
                "x-walgit-delivery: {}",
                hex::encode(sha1::Sha1::digest(body))
            )));
            assert!(headers.to_ascii_lowercase().contains(&format!(
                "x-walgit-signature: {}",
                WebhookDelivery::signature(b"fixture-secret", body)
            )));
        }
    }

    #[tokio::test]
    async fn oversized_event_and_empty_batch_do_not_contact_sink() {
        let sink = WebhookDelivery::new("http://127.0.0.1:1/events".into(), None);
        assert!(
            sink.deliver_with_limit(&[1234], 5)
                .await
                .unwrap_err()
                .to_string()
                .contains("single webhook event")
        );
        sink.deliver::<u32>(&[]).await.unwrap();
    }
}
