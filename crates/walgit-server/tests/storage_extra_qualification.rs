//! Additional acceptance using only isolated loopback S3 fixture storage.
mod fixture_store;
mod harness;

use anyhow::{Context, Result, ensure};
use fixture_store::local_s3_link;
use harness::{Server, TestRepo, git_in};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use walgit_store::{ObjectStoreExt, PutBody, PutMode, memory::MemoryStore};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires disposable loopback S3 fixture"]
async fn actual_s3_multipart_file_and_conditional_replacement() -> Result<()> {
    let store = local_s3_link(&format!("multipart-{}/", uuid::Uuid::new_v4().simple())).await?;
    assert_eq!(store.backend(), "s3");
    let size = 65 * 1024 * 1024 + 123;
    let data: Vec<u8> = (0..size)
        .map(|i| ((i ^ (i >> 11) ^ (i >> 20)) & 255) as u8)
        .collect();
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("fixture.bin");
    std::fs::write(&path, &data)?;
    // Default 64 MiB threshold and 32 MiB part size: three parts.
    let meta = store
        .put("large", PutBody::File(path), PutMode::Overwrite.into())
        .await?;
    assert_eq!(meta.size, size as u64);
    ensure!(
        meta.version.as_str().ends_with("-3"),
        "expected compound ETag with three parts: {:?}",
        meta.version
    );
    let (read, bytes) = store
        .get_bytes("large")
        .await?
        .context("missing multipart object")?;
    assert_eq!(read.version, meta.version);
    ensure!(bytes.as_ref() == data.as_slice(), "multipart read differs");
    let replaced = store
        .put_bytes(
            "large",
            b"new fixture".to_vec(),
            PutMode::Update(meta.version.clone()),
        )
        .await?;
    let err = store
        .put_bytes(
            "large",
            b"stale fixture".to_vec(),
            PutMode::Update(meta.version),
        )
        .await
        .expect_err("stale version accepted");
    assert!(err.is_precondition_failed());
    let (read, bytes) = store
        .get_bytes("large")
        .await?
        .context("missing replacement")?;
    assert_eq!(read.version, replaced.version);
    assert_eq!(bytes.as_ref(), b"new fixture");
    eprintln!("MULTIPART bytes={size} parts=3 byte_exact=true stale_cas_rejected=true");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn private_staged_packs_readable_by_cold_service_and_historical_export() -> Result<()> {
    let store = MemoryStore::shared();
    let cfg = |c: &mut walgit_config::Config| {
        c.wal.snapshot_every_entries = 0;
        c.wal.checkpoint_interval = std::time::Duration::ZERO;
        c.wal.checkpoint_tail_bytes = walgit_config::ByteSize::b(0);
    };
    let writer = Server::start_with_store_and_tweak(store.clone(), cfg).await?;
    writer.put_repo("t", "permissions").await?;
    let work = TestRepo::synthetic(2, 2)?;
    git_in(&work, &["branch", "-M", "main"])?;
    git_in(
        &work,
        &["push", &writer.repo_url("t", "permissions"), "main"],
    )?;
    let cold = Server::start_with_store_and_tweak(store, cfg).await?;
    let id = walgit_git::RepoId::new("t", "permissions")?;
    let handle = cold.state.registry.open(&id).await?;
    let _guard = handle.sync_full().await?;
    let manifest = handle.manifest();
    assert!(!manifest.packs.is_empty());
    let export = tempfile::tempdir()?;
    let owner = std::fs::metadata(export.path())?.uid();
    for pack in &manifest.packs {
        let checksum = gix_hash::ObjectId::from_hex(pack.checksum.as_bytes())?;
        let local = handle.local().pack_path(&checksum);
        handle.fetch_pack_into(pack, export.path()).await?;
        for ext in ["pack", "idx"] {
            let installed = local.with_extension(ext);
            let exported = export.path().join(format!("pack-{}.{ext}", pack.checksum));
            for file in [&installed, &exported] {
                let meta = std::fs::metadata(file)?;
                assert_eq!(meta.uid(), owner);
                assert_eq!(meta.permissions().mode() & 0o777, 0o600);
            }
            ensure!(
                std::fs::read(&installed)? == std::fs::read(&exported)?,
                "export bytes differ"
            );
        }
    }
    drop(_guard);
    let clone = tempfile::tempdir()?;
    git_in(
        clone.path(),
        &[
            "clone",
            "--branch",
            "main",
            &cold.repo_url("t", "permissions"),
            ".",
        ],
    )?;
    git_in(clone.path(), &["fsck", "--full"])?;
    eprintln!("STAGING_MODE=0600 owner_match=true export_byte_exact=true cold_fsck=true");
    Ok(())
}
