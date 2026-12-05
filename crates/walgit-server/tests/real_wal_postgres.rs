//! Cross-repository acceptance: actual RustFS, real Git/WAL, archived
//! retention gap, signed HTTP and durable Dev Plane PostgreSQL deduplication.
mod fixture_store;
mod harness;

use fixture_store::{copy_quiescent_repo, local_s3_link};
use harness::{Server, TestRepo, git_in};
use std::time::Duration;
use walgit_store::{ObjectStoreExt, PutMode, memory::MemoryStore};

async fn cursor(server: &Server, id: &walgit_git::RepoId) -> anyhow::Result<u64> {
    let handle = server.state.registry.open(id).await?;
    let (_, body) = handle
        .store()
        .get_bytes("events/cursor.json")
        .await?
        .ok_or_else(|| anyhow::anyhow!("missing durable cursor"))?;
    let v: serde_json::Value = serde_json::from_slice(&body)?;
    v["published_seq"]
        .as_u64()
        .ok_or_else(|| anyhow::anyhow!("invalid cursor"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires disposable local RustFS and Go/PostgreSQL acknowledgement-loss receiver"]
async fn real_wal_postgres_replay() -> anyhow::Result<()> {
    let endpoint = std::env::var("NUGGIT_REAL_WAL_FIXTURE_URL")?;
    let url = reqwest::Url::parse(&endpoint)?;
    anyhow::ensure!(
        url.scheme() == "http"
            && url.host_str() == Some("127.0.0.1")
            && url.port().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "fixture must be loopback"
    );
    let config = |c: &mut walgit_config::Config| {
        c.events.webhook_url = Some(endpoint.clone());
        c.events.webhook_secret = Some("real-wal-fixture-secret".into());
        c.events.sweep_interval = Duration::ZERO;
        c.wal.snapshot_every_entries = 0;
        c.wal.checkpoint_interval = Duration::ZERO;
        c.wal.checkpoint_tail_bytes = walgit_config::ByteSize::b(0);
    };
    let run = uuid::Uuid::new_v4().simple().to_string();
    let live_prefix = format!("nuggit-replay-{run}/live/");
    let archive_prefix = format!("nuggit-replay-{run}/archive/");
    let restore_prefix = format!("nuggit-replay-{run}/restore/");
    let live = local_s3_link(&live_prefix).await?;
    let archive = local_s3_link(&archive_prefix).await?;
    let restore = local_s3_link(&restore_prefix).await?;
    let server = Server::start_with_link(MemoryStore::shared(), live.clone(), config).await?;
    let id = walgit_git::RepoId::new("acme", "wire")?;
    server.put_repo("acme", "wire").await?;
    let bridge = server.state.bridge.clone().expect("bridge enabled");
    let src = TestRepo::synthetic(1, 1)?;
    git_in(&src, &["commit", "--allow-empty", "-m", "first"])?;
    git_in(&src, &["branch", "-M", "main"])?;
    git_in(
        &src,
        &["remote", "add", "origin", &server.repo_url("acme", "wire")],
    )?;
    git_in(&src, &["push", "-u", "origin", "main"])?;
    assert_eq!(bridge.catch_up(&id).await?.emitted, 1);
    assert_eq!(cursor(&server, &id).await?, 1);
    for label in ["second", "third"] {
        git_in(&src, &["commit", "--allow-empty", "-m", label])?;
        git_in(&src, &["push"])?;
    }
    let handle = server.state.registry.open(&id).await?;
    assert_eq!(handle.manifest().head_seq, 3);
    assert_eq!(handle.read_log(1, Some(3)).await?.len(), 3);
    let objects = copy_quiescent_repo(&live, &archive, "repos/acme/wire/").await?;
    assert_eq!(
        objects,
        copy_quiescent_repo(&archive, &restore, "repos/acme/wire/").await?
    );

    // An actual checkpoint folds away the source range. The live bridge
    // must fail closed even though an archive exists elsewhere.
    let cp = handle.write_checkpoint().await?;
    assert_eq!(cp.seq, 3);
    assert_eq!(handle.manifest().min_seq, 4);
    let err = bridge.catch_up(&id).await.expect_err("retained WAL gap");
    assert!(err.to_string().contains("retention gap"), "{err:#}");
    assert_eq!(cursor(&server, &id).await?, 1);
    let (live_manifest_meta, live_manifest) = live
        .get_bytes("repos/acme/wire/manifest.pb")
        .await?
        .unwrap();

    // The restored archive has the original repo identity and durable
    // cursor, not synthetic reconstructed events. Delivery two commits
    // in PostgreSQL and intentionally loses the acknowledgement.
    let restored = Server::start_with_link(MemoryStore::shared(), restore.clone(), config).await?;
    let recovered = restored.state.bridge.clone().expect("bridge enabled");
    let err = recovered
        .catch_up(&id)
        .await
        .expect_err("receiver loses second acknowledgement");
    assert!(err.to_string().contains("webhook sink"), "{err:#}");
    assert_eq!(cursor(&restored, &id).await?, 1);
    drop(recovered);
    drop(restored);

    let sibling = Server::start_with_link(
        MemoryStore::shared(),
        local_s3_link(&restore_prefix).await?,
        config,
    )
    .await?;
    let recovered = sibling.state.bridge.clone().expect("bridge enabled");
    let report = recovered.catch_up(&id).await?;
    assert_eq!(
        (report.from_seq, report.head_seq, report.emitted),
        (1, 3, 2)
    );
    assert_eq!(cursor(&sibling, &id).await?, 3);
    assert_eq!(recovered.catch_up(&id).await?.emitted, 0);
    assert_eq!(
        cursor(&server, &id).await?,
        1,
        "archive replay must not silently reset live cursor"
    );
    assert_eq!(
        sibling.ls_remote("acme", "wire").await?,
        server.ls_remote("acme", "wire").await?
    );
    let (now_meta, now_manifest) = live
        .get_bytes("repos/acme/wire/manifest.pb")
        .await?
        .unwrap();
    assert_eq!(now_meta.version, live_manifest_meta.version);
    assert_eq!(now_manifest, live_manifest);

    // Fixture-only explicit reconciliation, after quiescence, byte-exact
    // archival recovery and all sink acknowledgements. No production
    // reset API is introduced. CAS protects against a concurrent cursor write.
    let (old_meta, _) = handle
        .store()
        .get_bytes("events/cursor.json")
        .await?
        .unwrap();
    let (_, approved_cursor) = restore
        .get_bytes("repos/acme/wire/events/cursor.json")
        .await?
        .unwrap();
    handle
        .store()
        .put_bytes(
            "events/cursor.json",
            approved_cursor,
            PutMode::Update(old_meta.version),
        )
        .await?;
    assert_eq!(bridge.catch_up(&id).await?.emitted, 0);
    assert_eq!(cursor(&server, &id).await?, 3);
    println!(
        "actual Git/WAL sequences 1..3; live checkpoint gap frozen; archive {objects} byte-exact objects; cursor 1 after lost ack; fresh bridge cursor 3 after replay; explicit fixture reconciliation"
    );
    Ok(())
}
