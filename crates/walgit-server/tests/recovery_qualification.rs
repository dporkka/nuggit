//! Opt-in local acceptance. Two independent loopback RustFS instances and
//! disposable namespaces only. This is fixture tooling, not a production
//! restore API or authorization to reset a cursor.
mod fixture_store;
mod harness;

use anyhow::{Context, Result, ensure};
use fixture_store::local_s3_link_at;
use futures::TryStreamExt;
use harness::{Server, TestRepo, git_in};
use walgit_store::{DynStore, ObjectStoreExt, PutMode, StoreError, memory::MemoryStore};

fn config(c: &mut walgit_config::Config) {
    c.wal.snapshot_every_entries = 0;
    c.wal.checkpoint_interval = std::time::Duration::ZERO;
    c.wal.checkpoint_tail_bytes = walgit_config::ByteSize::b(0);
}

async fn create_or_verify(dest: &DynStore, key: &str, bytes: bytes::Bytes) -> Result<()> {
    match dest.put_bytes(key, bytes.clone(), PutMode::Create).await {
        Ok(_) | Err(StoreError::PreconditionFailed { .. }) => {}
        Err(e) => return Err(e.into()),
    }
    let (_, actual) = dest
        .get_bytes(key)
        .await?
        .context("destination object missing")?;
    ensure!(actual == bytes, "restore conflict at {key}");
    Ok(())
}

// A quiescent archive is copied data-first and the manifest last. A retry
// accepts only byte-identical existing objects. Source changes and conflicts
// are detected before publishing the restored manifest. Interrupted staging
// remains invisible to normal registry open.
async fn copy_resumable(
    source: &DynStore,
    dest: &DynStore,
    prefix: &str,
    interrupt_after: Option<usize>,
) -> Result<usize> {
    let key = format!("{prefix}manifest.pb");
    let (initial, manifest) = source
        .get_bytes(&key)
        .await?
        .context("source manifest missing")?;
    walgit_proto::manifest::decode(&manifest)?;
    let mut objects = source.list(prefix, None).try_collect::<Vec<_>>().await?;
    ensure!(
        objects.len() > 3 && objects.len() < 1000,
        "fixture object bound"
    );
    ensure!(
        objects.iter().any(|m| m.key == key),
        "manifest absent from listing"
    );
    objects.retain(|m| m.key != key);
    objects.sort_by(|a, b| a.key.cmp(&b.key));
    let mut total = 0u64;
    for (i, object) in objects.iter().enumerate() {
        total = total.checked_add(object.size).context("size overflow")?;
        ensure!(total <= 32 * 1024 * 1024, "fixture byte bound");
        let (meta, bytes) = source
            .get_bytes(&object.key)
            .await?
            .context("source object missing")?;
        ensure!(meta.version == object.version, "source changed during copy");
        create_or_verify(dest, &object.key, bytes).await?;
        if interrupt_after == Some(i + 1) {
            anyhow::bail!("injected interruption after {} data objects", i + 1);
        }
    }
    let (latest, bytes) = source
        .get_bytes(&key)
        .await?
        .context("source manifest vanished")?;
    ensure!(
        latest.version == initial.version && bytes == manifest,
        "source manifest changed"
    );
    create_or_verify(dest, &key, manifest).await?;
    Ok(objects.len() + 1)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires two independently disposable local S3 endpoints"]
async fn independent_storage_interrupted_restore() -> Result<()> {
    let source_endpoint = std::env::var("NUGGIT_TEST_S3_ENDPOINT")?;
    let destination_endpoint = std::env::var("NUGGIT_TEST_S3_DEST_ENDPOINT")?;
    ensure!(
        source_endpoint != destination_endpoint,
        "requires distinct servers"
    );
    let run = uuid::Uuid::new_v4().simple().to_string();
    let source = local_s3_link_at(
        &format!("independent-{run}/source/"),
        "NUGGIT_TEST_S3_ENDPOINT",
    )
    .await?;
    let archive = local_s3_link_at(
        &format!("independent-{run}/archive/"),
        "NUGGIT_TEST_S3_DEST_ENDPOINT",
    )
    .await?;
    let restored = local_s3_link_at(
        &format!("independent-{run}/restored/"),
        "NUGGIT_TEST_S3_DEST_ENDPOINT",
    )
    .await?;
    let rejected = local_s3_link_at(
        &format!("independent-{run}/rejected/"),
        "NUGGIT_TEST_S3_DEST_ENDPOINT",
    )
    .await?;
    let writer = Server::start_with_link(MemoryStore::shared(), source.clone(), config).await?;
    writer.put_repo("t", "independent").await?;
    let work = TestRepo::synthetic(2, 2)?;
    git_in(&work, &["branch", "-M", "main"])?;
    git_in(
        &work,
        &["push", &writer.repo_url("t", "independent"), "main"],
    )?;
    git_in(&work, &["commit", "--allow-empty", "-m", "third"])?;
    git_in(
        &work,
        &["push", &writer.repo_url("t", "independent"), "main"],
    )?;
    let refs = writer.ls_remote("t", "independent").await?;
    let tip = git_in(&work, &["rev-parse", "HEAD"])?;
    let id = walgit_git::RepoId::new("t", "independent")?;
    let handle = writer.state.registry.open(&id).await?;
    handle
        .publish_policy(Some(r#"{"version":1,"rules":[]}"#.into()))
        .await?;
    handle.write_checkpoint().await?;
    let policy = handle.policy_snapshot().await?;
    let prefix = "repos/t/independent/";
    let key = format!("{prefix}manifest.pb");
    let objects = copy_resumable(&source, &archive, prefix, None).await?;

    // Restore from the independent archive, without consulting the source.
    let err = copy_resumable(&archive, &restored, prefix, Some(2))
        .await
        .expect_err("injected interruption");
    assert!(err.to_string().contains("injected interruption"));
    assert!(
        !restored.exists(&key).await?,
        "partial restore must not expose a manifest"
    );
    let partial = Server::start_with_link(MemoryStore::shared(), restored.clone(), config).await?;
    assert!(partial.state.registry.open(&id).await.is_err());
    drop(partial);
    assert_eq!(
        copy_resumable(&archive, &restored, prefix, None).await?,
        objects
    );

    let cold = Server::start_with_link(MemoryStore::shared(), restored.clone(), config).await?;
    assert_eq!(cold.ls_remote("t", "independent").await?, refs);
    let clone = tempfile::tempdir()?;
    git_in(
        clone.path(),
        &[
            "clone",
            "--branch",
            "main",
            &cold.repo_url("t", "independent"),
            ".",
        ],
    )?;
    assert_eq!(
        git_in(clone.path(), &["rev-parse", "HEAD"])?.trim(),
        tip.trim()
    );
    git_in(clone.path(), &["fsck", "--full"])?;
    assert_eq!(
        cold.state
            .registry
            .open(&id)
            .await?
            .policy_snapshot()
            .await?,
        policy
    );

    // A wrong pre-existing staged object is rejected, never overwritten.
    let first = archive
        .list(prefix, None)
        .try_collect::<Vec<_>>()
        .await?
        .into_iter()
        .filter(|m| m.key != key)
        .min_by(|a, b| a.key.cmp(&b.key))
        .context("data object")?;
    rejected
        .put_bytes(&first.key, b"wrong fixture bytes".to_vec(), PutMode::Create)
        .await?;
    assert!(
        copy_resumable(&archive, &rejected, prefix, None)
            .await
            .expect_err("conflicting object")
            .to_string()
            .contains("restore conflict")
    );
    assert!(!rejected.exists(&key).await?);
    eprintln!(
        "INDEPENDENT_RESTORE objects={objects} interrupted_after=2 cold_open_rejected=true resumed=true conflicting_bytes_rejected=true git_fsck=true"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires disposable local S3 endpoint"]
async fn benchmark_manifest_cas_round_trip() -> Result<()> {
    use std::time::Instant;
    let run = uuid::Uuid::new_v4().simple().to_string();
    let store = local_s3_link_at(&format!("bench-{run}/"), "NUGGIT_TEST_S3_ENDPOINT").await?;
    let key = "benchmark/manifest.pb";
    let mut manifest = walgit_proto::v1::Manifest {
        format_version: walgit_proto::WAL_FORMAT_VERSION,
        repo: "benchmark/repo".into(),
        object_format: "sha1".into(),
        revision: 1,
        policy: Some(walgit_proto::v1::RepoPolicyState {
            revision: 1,
            json: Some(r#"{"version":1,"rules":[]}"#.into()),
        }),
        ..Default::default()
    };
    let mut version = store
        .put_bytes(
            key,
            walgit_proto::manifest::encode(&manifest),
            PutMode::Create,
        )
        .await?
        .version;
    let mut bare = Vec::new();
    let mut guarded = Vec::new();
    // Alternate order to reduce sequential warmup bias; 100 measured
    // samples per arm and 10 warmups. Both arms use conditional PUT.
    for i in 0..110 {
        for guard in if i % 2 == 0 {
            [false, true]
        } else {
            [true, false]
        } {
            let start = Instant::now();
            if guard {
                let (meta, raw) = store.get_bytes(key).await?.context("manifest missing")?;
                assert_eq!(meta.version, version);
                assert_eq!(walgit_proto::manifest::decode(&raw)?, manifest);
            }
            manifest.revision += 1;
            version = store
                .put_bytes(
                    key,
                    walgit_proto::manifest::encode(&manifest),
                    PutMode::Update(version),
                )
                .await?
                .version;
            if i >= 10 {
                (if guard { &mut guarded } else { &mut bare })
                    .push(start.elapsed().as_secs_f64() * 1000.0);
            }
        }
    }
    fn report(label: &str, v: &mut [f64], requests: usize) {
        v.sort_by(f64::total_cmp);
        let total: f64 = v.iter().sum();
        eprintln!(
            "MANIFEST_CAS_BENCH arm={label} n={} requests_per_operation={requests} p50_ms={:.3} p95_ms={:.3} sequential_ops_per_s={:.2}",
            v.len(),
            v[v.len() / 2],
            v[(v.len() * 95 / 100) - 1],
            1000.0 * v.len() as f64 / total
        );
    }
    report("conditional_put_only", &mut bare, 1);
    report("authoritative_get_plus_conditional_put", &mut guarded, 2);
    assert_eq!(bare.len(), 100);
    assert_eq!(guarded.len(), 100);
    Ok(())
}
