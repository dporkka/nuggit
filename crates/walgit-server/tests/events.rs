//! Events (docs/EVENTS.md): the bridge publishes exactly what the WAL
//! committed, from a durable cursor; the GCS-notification wake-up; the sweep;
//! a sink failure keeps the cursor.
mod harness;

const ZERO_OID: &str = "0000000000000000000000000000000000000000";

type TestResult = anyhow::Result<()>;
use harness::{Server, TestRepo, git_in};
use std::time::Duration;

type Captured = std::sync::Arc<std::sync::Mutex<Vec<serde_json::Value>>>;

/// The webhook sink's target: records every event it receives (the bus as
/// the test sees it).
async fn webhook() -> (String, Captured) {
    let captured: Captured = Default::default();
    let app = axum::Router::new().route(
        "/events",
        axum::routing::post({
            let captured = captured.clone();
            move |axum::Json(batch): axum::Json<Vec<serde_json::Value>>| {
                let captured = captured.clone();
                async move {
                    captured.lock().unwrap().extend(batch);
                    axum::http::StatusCode::OK
                }
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.ok();
    });
    (format!("http://{addr}/events"), captured)
}

fn bridge_cfg(url: &str, sweep: Duration) -> impl FnOnce(&mut walgit_config::Config) + '_ {
    move |c| {
        c.events.webhook_url = Some(url.to_string());
        c.events.sweep_interval = sweep;
    }
}

async fn cursor_seq(server: &Server, owner: &str, name: &str) -> Option<u64> {
    use walgit_store::ObjectStoreExt;
    let id = walgit_git::RepoId::new(owner, name).unwrap();
    let h = server.state.registry.open(&id).await.unwrap();
    let (_, bytes) = h.store().get_bytes("events/cursor.json").await.unwrap()?;
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    v["published_seq"].as_u64()
}

async fn wait_for(captured: &Captured, n: usize) -> Vec<serde_json::Value> {
    let t0 = std::time::Instant::now();
    loop {
        let got = captured.lock().unwrap().clone();
        if got.len() >= n {
            return got;
        }
        assert!(
            t0.elapsed() < Duration::from_secs(10),
            "timed out waiting for {n} events; got {got:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn gcs_notification(object: &str, event_type: &str) -> serde_json::Value {
    serde_json::json!({
        "message": {
            "attributes": { "objectId": object, "eventType": event_type,
                            "bucketId": "walgit-store", "objectGeneration": "7" },
            "data": "", "messageId": "1", "publishTime": "2026-08-20T00:00:00Z"
        },
        "subscription": "projects/p/subscriptions/walgit-store-changes"
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bridge_publishes_from_cursor_exactly_once() -> TestResult {
    let (url, captured) = webhook().await;
    let server = Server::start_with_tweak(bridge_cfg(&url, Duration::ZERO)).await?;
    let bridge = server.state.bridge.clone().expect("bridge enabled");
    server.put_repo("t", "r").await?;
    let id = walgit_git::RepoId::new("t", "r")?;

    let src = TestRepo::synthetic(1, 1)?;
    git_in(&src, &["commit", "--allow-empty", "-m", "a"])?;
    git_in(&src, &["branch", "-M", "main"])?;
    git_in(
        &src,
        &["remote", "add", "origin", &server.repo_url("t", "r")],
    )?;
    git_in(&src, &["push", "-u", "origin", "main"])?;
    git_in(&src, &["commit", "--allow-empty", "-m", "b"])?;
    git_in(&src, &["push"])?;
    assert!(
        captured.lock().unwrap().is_empty(),
        "nothing reaches the bus until the bridge runs"
    );

    // First catch-up: cold cursor → everything readable (seq 1..=2).
    let r = bridge.catch_up(&id).await?;
    assert_eq!((r.from_seq, r.head_seq, r.emitted, r.gap), (0, 2, 2, None));
    let got = wait_for(&captured, 2).await;
    assert_eq!(got[0]["action"], "create");
    assert_eq!(
        got[0]["old"], ZERO_OID,
        "create carries the zero OID, never empty"
    );
    assert_eq!(got[0]["_walgit"]["seq"], "1");
    assert_eq!(got[1]["action"], "update");
    assert_eq!(got[1]["_walgit"]["seq"], "2");
    assert_eq!(got[1]["_walgit"]["entry_kind"], "push");
    assert_eq!(got[1]["repo"], "t/r");
    assert_eq!(got[1]["ref_name"], "refs/heads/main");
    assert_eq!(got[1]["pusher"], "anon");
    assert!(
        !got[1]["correlation_id"].as_str().unwrap().is_empty(),
        "the request id the middleware minted travels WAL meta → event"
    );
    assert_eq!(cursor_seq(&server, "t", "r").await, Some(2));

    // Again: nothing new, nothing published, cursor untouched.
    let r = bridge.catch_up(&id).await?;
    assert_eq!((r.from_seq, r.head_seq, r.emitted), (2, 2, 0));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(captured.lock().unwrap().len(), 2);

    // The GCS notification of the manifest CAS is the wake-up.
    git_in(&src, &["push", "origin", ":refs/heads/main"])?;
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{}/_events/notify", server.base_url))
        .json(&gcs_notification(
            "repos/t/r/manifest.pb",
            "OBJECT_FINALIZE",
        ))
        .send()
        .await?;
    assert_eq!(resp.status(), 200);
    let report: serde_json::Value = resp.json().await?;
    assert_eq!(report[0]["emitted"], 1);
    let got = wait_for(&captured, 3).await;
    assert_eq!(got[2]["action"], "delete");
    assert_eq!(
        got[2]["new"], ZERO_OID,
        "delete carries the zero OID, never empty"
    );
    assert_eq!(cursor_seq(&server, "t", "r").await, Some(3));

    // An S3-shaped notification (MinIO/rustfs/Ceph emit the same) and a plain `{"repo": …}` wake
    // the same catch-up; with nothing new they are acked with an empty report list.
    for body in [
        serde_json::json!({"Records": [{"eventName": "ObjectCreated:Put", "s3": {"object": {"key": "repos/t/r/manifest.pb"}}}]}),
        serde_json::json!({"repo": "t/r"}),
        serde_json::json!({"key": "repos/t/r/manifest.pb"}),
    ] {
        let resp = client
            .post(format!("{}/_events/notify", server.base_url))
            .json(&body)
            .send()
            .await?;
        assert_eq!(resp.status(), 200, "{body}");
        let report: serde_json::Value = resp.json().await?;
        assert_eq!(report[0]["emitted"], 0, "{body}: {report}");
    }

    // Other objects and other event types are acked and ignored.
    for (obj, ty) in [
        ("repos/t/r/wal/abc.pack", "OBJECT_FINALIZE"),
        ("repos/t/r/manifest.pb", "OBJECT_DELETE"),
        ("repos/t/r/events/cursor.json", "OBJECT_FINALIZE"),
    ] {
        let resp = client
            .post(format!("{}/_events/notify", server.base_url))
            .json(&gcs_notification(obj, ty))
            .send()
            .await?;
        assert_eq!(resp.status(), 200, "{obj} {ty}");
    }
    // A late notification for a repo deleted since: 200, nothing to do
    // (a 503 would have Pub/Sub retry it for days).
    let del = client
        .delete(format!("{}/t/r", server.base_url))
        .send()
        .await?;
    assert_eq!(del.status(), 204);
    let resp = client
        .post(format!("{}/_events/notify", server.base_url))
        .json(&gcs_notification(
            "repos/t/r/manifest.pb",
            "OBJECT_FINALIZE",
        ))
        .send()
        .await?;
    assert_eq!(resp.status(), 200);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(captured.lock().unwrap().len(), 3);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bridge_sweep_timer_publishes_without_notifications() -> TestResult {
    let (url, captured) = webhook().await;
    let server = Server::start_with_tweak(bridge_cfg(&url, Duration::from_millis(200))).await?;
    server.put_repo("t", "r").await?;
    let src = TestRepo::synthetic(1, 1)?;
    git_in(&src, &["commit", "--allow-empty", "-m", "a"])?;
    git_in(&src, &["branch", "-M", "main"])?;
    git_in(
        &src,
        &["remote", "add", "origin", &server.repo_url("t", "r")],
    )?;
    git_in(&src, &["push", "-u", "origin", "main"])?;
    let got = wait_for(&captured, 1).await;
    assert_eq!(got[0]["action"], "create");
    assert_eq!(got[0]["_walgit"]["seq"], "1");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bridge_sink_failure_keeps_the_cursor() -> TestResult {
    // Nothing listens here: every delivery fails.
    let server =
        Server::start_with_tweak(bridge_cfg("http://127.0.0.1:1/events", Duration::ZERO)).await?;
    let bridge = server.state.bridge.clone().expect("bridge enabled");
    server.put_repo("t", "r").await?;
    let id = walgit_git::RepoId::new("t", "r")?;
    let src = TestRepo::synthetic(1, 1)?;
    git_in(&src, &["commit", "--allow-empty", "-m", "a"])?;
    git_in(&src, &["branch", "-M", "main"])?;
    git_in(
        &src,
        &["remote", "add", "origin", &server.repo_url("t", "r")],
    )?;
    git_in(&src, &["push", "-u", "origin", "main"])?;

    let err = bridge.catch_up(&id).await.expect_err("sink down");
    assert!(err.to_string().contains("webhook sink"), "{err:#}");
    assert_eq!(
        cursor_seq(&server, "t", "r").await,
        None,
        "cursor must not advance"
    );

    let resp = reqwest::Client::new()
        .post(format!("{}/_events/notify", server.base_url))
        .json(&gcs_notification(
            "repos/t/r/manifest.pb",
            "OBJECT_FINALIZE",
        ))
        .send()
        .await?;
    assert_eq!(resp.status(), 503, "non-2xx so Pub/Sub redelivers");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bridge_retention_gap_freezes_cold_cursor() -> TestResult {
    let (url, captured) = webhook().await;
    let server = Server::start_with_tweak(bridge_cfg(&url, Duration::ZERO)).await?;
    let bridge = server.state.bridge.clone().expect("bridge enabled");
    server.put_repo("t", "r").await?;
    let id = walgit_git::RepoId::new("t", "r")?;
    let src = TestRepo::synthetic(1, 1)?;
    git_in(&src, &["commit", "--allow-empty", "-m", "a"])?;
    git_in(&src, &["branch", "-M", "main"])?;
    git_in(
        &src,
        &["remote", "add", "origin", &server.repo_url("t", "r")],
    )?;
    git_in(&src, &["push", "-u", "origin", "main"])?;
    let handle = server.state.registry.open(&id).await?;
    assert_eq!(
        handle.read_log_bounded(1, 1, 32 * 1024 * 1024).await?.len(),
        1
    );
    assert!(handle.read_log_bounded(1, 1, 1).await.is_err());
    let cp = handle.write_checkpoint().await?;
    assert_eq!(cp.seq, 1);
    assert_eq!(handle.manifest().min_seq, 2);
    let err = bridge
        .catch_up(&id)
        .await
        .expect_err("cold cursor has missing history");
    assert!(err.to_string().contains("retention gap"), "{err:#}");
    assert_eq!(cursor_seq(&server, "t", "r").await, None);
    assert!(captured.lock().unwrap().is_empty());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bridge_ahead_cursor_is_not_rewritten() -> TestResult {
    use walgit_store::{ObjectStoreExt, PutMode};
    let (url, captured) = webhook().await;
    let server = Server::start_with_tweak(bridge_cfg(&url, Duration::ZERO)).await?;
    let bridge = server.state.bridge.clone().expect("bridge enabled");
    server.put_repo("t", "r").await?;
    let id = walgit_git::RepoId::new("t", "r")?;
    let handle = server.state.registry.open(&id).await?;
    handle
        .store()
        .put_bytes(
            "events/cursor.json",
            serde_json::to_vec(&serde_json::json!({"published_seq":9,"updated_at":"fixture"}))?,
            PutMode::Create,
        )
        .await?;
    assert!(bridge.catch_up(&id).await.is_err());
    assert_eq!(cursor_seq(&server, "t", "r").await, Some(9));
    assert!(captured.lock().unwrap().is_empty());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bridge_delivers_committed_entries_across_burned_orphan_slot() -> TestResult {
    use walgit_store::{ObjectStoreExt, PutMode};
    let (url, captured) = webhook().await;
    let server = Server::start_with_tweak(bridge_cfg(&url, Duration::ZERO)).await?;
    let bridge = server.state.bridge.clone().expect("bridge enabled");
    server.put_repo("t", "sparse").await?;
    let id = walgit_git::RepoId::new("t", "sparse")?;
    let src = TestRepo::synthetic(1, 1)?;
    git_in(&src, &["branch", "-M", "main"])?;
    git_in(
        &src,
        &["remote", "add", "origin", &server.repo_url("t", "sparse")],
    )?;
    git_in(&src, &["push", "-u", "origin", "main"])?;
    let handle = server.state.registry.open(&id).await?;
    let head = handle.manifest().head_seq;
    let orphan = walgit_proto::keys::log_segment_key(head + 1);
    // Simulate the exact crash boundary: immutable log PUT without manifest CAS.
    handle
        .store()
        .put_bytes(&orphan, b"uncommitted orphan".to_vec(), PutMode::Create)
        .await?;
    git_in(&src, &["commit", "--allow-empty", "-m", "next"])?;
    git_in(&src, &["push"])?;
    let report = bridge.catch_up(&id).await?;
    assert_eq!(report.head_seq, head + 2);
    assert_eq!(report.emitted, 2);
    let got = wait_for(&captured, 2).await;
    assert_eq!(got[0]["_walgit"]["seq"], head.to_string());
    assert_eq!(got[1]["_walgit"]["seq"], (head + 2).to_string());
    assert_eq!(cursor_seq(&server, "t", "sparse").await, Some(head + 2));
    assert_eq!(bridge.catch_up(&id).await?.emitted, 0);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bridge_cold_catch_up_does_not_read_acknowledged_wal() -> TestResult {
    use walgit_store::{
        ObjectStoreExt,
        fault::{FaultPlan, FaultStore},
    };
    let (url, captured) = webhook().await;
    let cfg = |c: &mut walgit_config::Config| {
        bridge_cfg(&url, Duration::ZERO)(c);
        c.wal.snapshot_every_entries = 0;
        c.wal.checkpoint_interval = Duration::ZERO;
        c.wal.checkpoint_tail_bytes = walgit_config::ByteSize::b(0);
    };
    let writer = Server::start_with_tweak(cfg).await?;
    let id = walgit_git::RepoId::new("t", "bounded-cold")?;
    writer.put_repo("t", "bounded-cold").await?;
    let src = TestRepo::synthetic(1, 1)?;
    git_in(&src, &["branch", "-M", "main"])?;
    let remote = writer.repo_url("t", "bounded-cold");
    git_in(&src, &["push", &remote, "main"])?;
    let original = writer.state.bridge.clone().expect("bridge enabled");
    assert_eq!(original.catch_up(&id).await?.emitted, 1);
    git_in(&src, &["commit", "--allow-empty", "-m", "second"])?;
    git_in(&src, &["push", &remote, "main"])?;
    let link = FaultStore::new(writer.store.clone(), "cold-events", 123);
    link.set(FaultPlan {
        deny_keys: vec![walgit_proto::keys::log_segment_key(1)],
        ..Default::default()
    });
    let cold = Server::start_with_link(writer.store.clone(), link.clone(), cfg).await?;
    let report = cold
        .state
        .bridge
        .as_ref()
        .expect("bridge enabled")
        .catch_up(&id)
        .await?;
    assert_eq!(
        (report.from_seq, report.head_seq, report.emitted),
        (1, 2, 1)
    );
    assert_eq!(
        link.stats()
            .denied
            .load(std::sync::atomic::Ordering::SeqCst),
        0,
        "bridge attempted to materialize an already acknowledged segment"
    );
    let (_, bytes) = writer
        .store
        .get_bytes("repos/t/bounded-cold/events/cursor.json")
        .await?
        .expect("cursor");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes)?["published_seq"],
        2
    );
    assert_eq!(captured.lock().unwrap().len(), 2);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bridge_multiple_windows_reuse_one_manifest_snapshot() -> TestResult {
    use std::sync::atomic::Ordering;
    use walgit_proto::v1::{EntryKind, LogEntry, LogSegmentRef, Manifest};
    use walgit_store::{ObjectStoreExt, PutMode, fault::FaultStore, memory::MemoryStore};
    let (url, captured) = webhook().await;
    let truth = MemoryStore::shared();
    let id = walgit_git::RepoId::new("t", "two-windows")?;
    let scoped = walgit_store::Prefixed::new(truth.clone(), id.store_prefix());
    let entries: Vec<_> = (1..=129)
        .map(|seq| LogEntry {
            seq,
            kind: EntryKind::Settings as i32,
            ..Default::default()
        })
        .collect();
    let bytes = walgit_proto::frame::encode_entries(entries.iter());
    let key = walgit_proto::keys::log_segment_key(1);
    let manifest = Manifest {
        format_version: walgit_proto::WAL_FORMAT_VERSION,
        repo: id.to_string(),
        object_format: "sha1".into(),
        head_seq: 129,
        min_seq: 1,
        revision: 1,
        log_segments: vec![LogSegmentRef {
            key: key.clone(),
            first_seq: 1,
            last_seq: 129,
            size: bytes.len() as u64,
            sealed: true,
        }],
        ..Default::default()
    };
    scoped.put_bytes(&key, bytes, PutMode::Create).await?;
    scoped
        .put_bytes(
            "manifest.pb",
            walgit_proto::manifest::encode(&manifest),
            PutMode::Create,
        )
        .await?;
    let link = FaultStore::new(truth.clone(), "two-windows", 42);
    let cold =
        Server::start_with_link(truth, link.clone(), bridge_cfg(&url, Duration::ZERO)).await?;
    let before = link.stats().ops.load(Ordering::SeqCst);
    let report = cold.state.bridge.as_ref().unwrap().catch_up(&id).await?;
    let calls = link.stats().ops.load(Ordering::SeqCst) - before;
    assert_eq!(
        (report.from_seq, report.head_seq, report.emitted),
        (0, 129, 0)
    );
    // 1 manifest GET + 1 cursor GET + 2 overlapping segment GETs + 1 cursor PUT.
    assert_eq!(calls, 5, "unexpected extra reads/materialization");
    assert!(captured.lock().unwrap().is_empty());
    Ok(())
}
