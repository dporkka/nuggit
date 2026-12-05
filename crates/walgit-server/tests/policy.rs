//! Per-repo push policy: HTTP get/put/delete and receive-pack enforcement.
mod fixture_store;
mod harness;
use fixture_store::{copy_quiescent_repo, local_s3_link};

type TestResult = anyhow::Result<()>;
use anyhow::Context;
use harness::{Server, TestRepo, git_in};
use std::process::Command;

const PROTECT_MAIN: &str = r#"{
  "version": 1,
  "rules": [
    {
      "name": "lock-main",
      "match": { "refs": ["refs/heads/main"] },
      "effect": {
        "protect": { "restricts": ["delete", "force-push"] }
      }
    }
  ]
}"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn policy_http_roundtrip() -> TestResult {
    let server = Server::start().await?;
    server.put_repo("t", "r").await?;

    let client = reqwest::Client::new();
    let url = format!("{}/t/r/policy", server.base_url);

    let empty = client.get(&url).send().await?;
    assert_eq!(empty.status(), 200);
    let body: serde_json::Value = empty.json().await?;
    assert_eq!(body["rules"].as_array().unwrap().len(), 0);

    let put = client
        .put(&url)
        .header("content-type", "application/json")
        .body(PROTECT_MAIN)
        .send()
        .await?;
    assert_eq!(
        put.status(),
        204,
        "{}",
        put.text().await.unwrap_or_default()
    );

    let got = client.get(&url).send().await?;
    let body: serde_json::Value = got.json().await?;
    assert_eq!(body["rules"][0]["name"], "lock-main");
    assert_eq!(body["rules"][0]["match"]["refs"][0], "refs/heads/main");

    let del = client.delete(&url).send().await?;
    assert_eq!(del.status(), 204);
    let empty = client.get(&url).send().await?;
    let body: serde_json::Value = empty.json().await?;
    assert_eq!(body["rules"].as_array().unwrap().len(), 0);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn policy_missing_repo_is_404() -> TestResult {
    let server = Server::start().await?;
    let status = reqwest::Client::new()
        .get(format!("{}/no/such/policy", server.base_url))
        .send()
        .await?
        .status();
    assert_eq!(status, 404);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn protected_main_rejects_force_and_delete() -> TestResult {
    let server = Server::start().await?;
    server.put_repo("t", "r").await?;
    let put = reqwest::Client::new()
        .put(format!("{}/t/r/policy", server.base_url))
        .header("content-type", "application/json")
        .body(PROTECT_MAIN)
        .send()
        .await?;
    assert_eq!(put.status(), 204);

    let src = TestRepo::synthetic(1, 1)?;
    git_in(&src, &["commit", "--allow-empty", "-m", "a"])?;
    git_in(&src, &["branch", "-M", "main"])?;
    git_in(
        &src,
        &["remote", "add", "origin", &server.repo_url("t", "r")],
    )?;
    git_in(&src, &["push", "origin", "main"])?;

    // Unrelated history + --force: policy, not CAS, must reject.
    git_in(&src, &["checkout", "--orphan", "other"])?;
    git_in(&src, &["commit", "--allow-empty", "-m", "other"])?;
    let force = Command::new("git")
        .current_dir(&*src)
        .args(["push", "--force", "origin", "other:main"])
        .output()?;
    let stderr = String::from_utf8_lossy(&force.stderr);
    assert!(
        !force.status.success(),
        "force-push of protected main succeeded: {stderr}"
    );
    assert!(
        stderr.contains("lock-main") || stderr.contains("rejected by rule"),
        "stderr should name the rule: {stderr}"
    );

    let del = Command::new("git")
        .current_dir(&*src)
        .args(["push", "origin", ":refs/heads/main"])
        .output()?;
    let stderr = String::from_utf8_lossy(&del.stderr);
    assert!(!del.status.success(), "delete of protected main succeeded");
    assert!(
        stderr.contains("lock-main") || stderr.contains("rejected by rule"),
        "stderr should name the rule: {stderr}"
    );

    // Unprotected branch may be force-pushed (orphan onto a new name).
    git_in(&src, &["checkout", "--orphan", "topic"])?;
    git_in(&src, &["commit", "--allow-empty", "-m", "topic"])?;
    git_in(&src, &["push", "origin", "topic"])?;
    git_in(&src, &["checkout", "--orphan", "topic2"])?;
    git_in(&src, &["commit", "--allow-empty", "-m", "topic-other"])?;
    git_in(&src, &["push", "--force", "origin", "topic2:topic"])
        .context("force-push of unprotected topic")?;

    // After clearing policy, force-push of main is allowed.
    let cleared = reqwest::Client::new()
        .delete(format!("{}/t/r/policy", server.base_url))
        .send()
        .await?;
    assert_eq!(cleared.status(), 204);
    git_in(&src, &["push", "--force", "origin", "other:main"])?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn authenticated_writer_cannot_remove_default_protections_or_delete_repo() -> TestResult {
    let server = Server::start_with_tweak(|c| {
        c.server.auth.mode = walgit_config::AuthMode::Token;
        c.server.auth.anonymous_read = false;
        c.server.auth.tokens = vec![walgit_config::StaticToken {
            principal: "writer".into(),
            token: "fixture-writer".into(),
            token_env: None,
            write: true,
        }];
    })
    .await?;
    let client = reqwest::Client::new();
    let url = format!("{}/t/secure", server.base_url);
    assert_eq!(
        client
            .put(&url)
            .bearer_auth("fixture-writer")
            .send()
            .await?
            .status(),
        201
    );
    let src = TestRepo::synthetic(1, 1)?;
    git_in(&src, &["branch", "-M", "main"])?;
    git_in(
        &src,
        &["remote", "add", "origin", &server.repo_url("t", "secure")],
    )?;
    let header = "http.extraHeader=Authorization: Bearer fixture-writer";
    git_in(&src, &["-c", header, "push", "-u", "origin", "main"])?;
    let initial = git_in(&src, &["rev-parse", "HEAD"])?;
    git_in(&src, &["commit", "--allow-empty", "-m", "fast forward"])?;
    git_in(&src, &["-c", header, "push"])?;
    let final_tip = git_in(&src, &["rev-parse", "HEAD"])?;
    assert_ne!(initial, final_tip);
    for args in [
        vec!["-c", header, "push", "--force", "origin", "HEAD~1:main"],
        vec!["-c", header, "push", "origin", ":refs/heads/main"],
    ] {
        let result = Command::new("git").current_dir(&*src).args(args).output()?;
        assert!(
            !result.status.success(),
            "destructive ref change was admitted"
        );
        assert!(String::from_utf8_lossy(&result.stderr).contains("default-protect-destructive"));
    }
    let policy = format!("{url}/policy");
    assert_eq!(
        client
            .put(&policy)
            .bearer_auth("fixture-writer")
            .body(r#"{"version":1,"rules":[]}"#)
            .send()
            .await?
            .status(),
        403
    );
    assert_eq!(
        client
            .delete(&policy)
            .bearer_auth("fixture-writer")
            .send()
            .await?
            .status(),
        403
    );
    assert_eq!(
        client
            .delete(&url)
            .bearer_auth("fixture-writer")
            .send()
            .await?
            .status(),
        403
    );
    let current = git_in(
        &src,
        &["-c", header, "ls-remote", "origin", "refs/heads/main"],
    )?;
    assert!(current.contains(final_tip.trim()));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn explicit_admin_can_install_policy_and_clear_restores_default() -> TestResult {
    let server = Server::start_with_tweak(|c| {
        c.server.auth.mode = walgit_config::AuthMode::Token;
        c.server.auth.anonymous_read = false;
        c.server.auth.repo_admins = vec!["admin".into()];
        c.server.auth.tokens = vec![
            walgit_config::StaticToken {
                principal: "admin".into(),
                token: "fixture-admin".into(),
                token_env: None,
                write: true,
            },
            walgit_config::StaticToken {
                principal: "reader".into(),
                token: "fixture-reader".into(),
                token_env: None,
                write: false,
            },
        ];
        c.server.auth.repo_admins.push("reader".into());
    })
    .await?;
    let client = reqwest::Client::new();
    let url = format!("{}/t/admin", server.base_url);
    assert_eq!(
        client
            .put(&url)
            .bearer_auth("fixture-admin")
            .send()
            .await?
            .status(),
        201
    );
    let policy = format!("{url}/policy");
    let get = || client.get(&policy).bearer_auth("fixture-admin");
    let initial: serde_json::Value = get().send().await?.error_for_status()?.json().await?;
    assert_eq!(initial["rules"][0]["name"], "default-protect-destructive");
    let empty = r#"{"version":1,"rules":[]}"#;
    assert_eq!(
        client
            .put(&policy)
            .bearer_auth("fixture-reader")
            .body(empty)
            .send()
            .await?
            .status(),
        403
    );
    assert_eq!(
        client
            .put(&policy)
            .bearer_auth("fixture-admin")
            .body(empty)
            .send()
            .await?
            .status(),
        204
    );
    let explicit: serde_json::Value = get().send().await?.error_for_status()?.json().await?;
    assert_eq!(explicit["rules"].as_array().unwrap().len(), 0);
    assert_eq!(
        client
            .delete(&policy)
            .bearer_auth("fixture-admin")
            .send()
            .await?
            .status(),
        204
    );
    let restored: serde_json::Value = get().send().await?.error_for_status()?.json().await?;
    assert_eq!(restored, initial);
    Ok(())
}

// Pause precisely before the writer's manifest CAS, after the receive-pack
// policy decision. The admin has a separate server and object-store link.
struct ManifestGate {
    inner: walgit_store::DynStore,
    armed: std::sync::atomic::AtomicBool,
    lose_after_commit: std::sync::atomic::AtomicBool,
    hold_success: std::sync::atomic::AtomicBool,
    entered: tokio::sync::Notify,
    resume: tokio::sync::Notify,
}

#[async_trait::async_trait]
impl walgit_store::ObjectStore for ManifestGate {
    fn backend(&self) -> &'static str {
        self.inner.backend()
    }
    async fn get(
        &self,
        key: &str,
        opts: walgit_store::GetOptions,
    ) -> walgit_store::Result<walgit_store::GetResult> {
        self.inner.get(key, opts).await
    }
    async fn head(&self, key: &str) -> walgit_store::Result<Option<walgit_store::ObjectMeta>> {
        self.inner.head(key).await
    }
    async fn put(
        &self,
        key: &str,
        body: walgit_store::PutBody,
        opts: walgit_store::PutOptions,
    ) -> walgit_store::Result<walgit_store::ObjectMeta> {
        if key.ends_with("/manifest.pb")
            && self.armed.swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            if self
                .lose_after_commit
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                let _ = self.inner.put(key, body, opts).await?;
                self.entered.notify_one();
                self.resume.notified().await;
                return Err(walgit_store::StoreError::Retryable(anyhow::anyhow!(
                    "fixture lost acknowledgement after committed conditional PUT"
                )));
            }
            if self.hold_success.load(std::sync::atomic::Ordering::SeqCst) {
                let meta = self.inner.put(key, body, opts).await?;
                self.entered.notify_one();
                self.resume.notified().await;
                return Ok(meta);
            }
            self.entered.notify_one();
            self.resume.notified().await;
        }
        self.inner.put(key, body, opts).await
    }
    async fn delete(
        &self,
        key: &str,
        version: Option<walgit_store::Version>,
    ) -> walgit_store::Result<()> {
        self.inner.delete(key, version).await
    }
    fn list(
        &self,
        prefix: &str,
        after: Option<&str>,
    ) -> walgit_store::BoxStream<'static, walgit_store::Result<walgit_store::ObjectMeta>> {
        self.inner.list(prefix, after)
    }
    async fn list_prefixes(&self, prefix: &str) -> walgit_store::Result<Vec<String>> {
        self.inner.list_prefixes(prefix).await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn policy_revocation_wins_before_stale_ref_cas() -> TestResult {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use std::time::Duration;
    let store = walgit_store::memory::MemoryStore::shared();
    let gate = Arc::new(ManifestGate {
        inner: store.clone(),
        armed: AtomicBool::new(false),
        lose_after_commit: AtomicBool::new(false),
        hold_success: AtomicBool::new(false),
        entered: tokio::sync::Notify::new(),
        resume: tokio::sync::Notify::new(),
    });
    let config = |c: &mut walgit_config::Config| {
        c.wal.snapshot_every_entries = 0;
        c.wal.checkpoint_interval = Duration::ZERO;
        c.wal.checkpoint_tail_bytes = walgit_config::ByteSize::b(0);
    };
    let writer = Server::start_with_link(store.clone(), gate.clone(), config).await?;
    let admin = Server::start_with_store_and_tweak(store, config).await?;
    writer.put_repo("t", "policy-race").await?;
    let src = TestRepo::synthetic(1, 1)?;
    git_in(&src, &["branch", "-M", "main"])?;
    let remote = writer.repo_url("t", "policy-race");
    git_in(&src, &["remote", "add", "origin", &remote])?;
    git_in(&src, &["push", "-u", "origin", "main"])?;
    let initial = admin.ls_remote("t", "policy-race").await?;
    let client = reqwest::Client::new();
    let policy = format!("{}/t/policy-race/policy", admin.base_url);
    assert_eq!(
        client
            .put(&policy)
            .body(r#"{"version":1,"rules":[]}"#)
            .send()
            .await?
            .status(),
        204
    );
    gate.armed.store(true, Ordering::SeqCst);
    let dir = src.dir.clone();
    let push = tokio::task::spawn_blocking(move || {
        Command::new("git")
            .current_dir(dir)
            .args(["push", "origin", ":refs/heads/main"])
            .output()
    });
    tokio::time::timeout(Duration::from_secs(15), gate.entered.notified()).await?;
    let revoked = client.put(&policy).body(PROTECT_MAIN).send().await;
    gate.resume.notify_one();
    assert_eq!(revoked?.status(), 204);
    let outcome = tokio::time::timeout(Duration::from_secs(20), push).await???;
    let current = admin.ls_remote("t", "policy-race").await?;
    assert!(
        !outcome.status.success(),
        "stale authorization committed after revocation: {current}"
    );
    assert_eq!(
        current, initial,
        "protected ref moved after acknowledged revocation"
    );
    Ok(())
}

fn gate_link(inner: walgit_store::DynStore) -> std::sync::Arc<ManifestGate> {
    std::sync::Arc::new(ManifestGate {
        inner,
        armed: std::sync::atomic::AtomicBool::new(false),
        lose_after_commit: std::sync::atomic::AtomicBool::new(false),
        hold_success: std::sync::atomic::AtomicBool::new(false),
        entered: tokio::sync::Notify::new(),
        resume: tokio::sync::Notify::new(),
    })
}

fn isolated_cfg(c: &mut walgit_config::Config) {
    c.wal.snapshot_every_entries = 0;
    c.wal.checkpoint_interval = std::time::Duration::ZERO;
    c.wal.checkpoint_tail_bytes = walgit_config::ByteSize::b(0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "requires disposable local RustFS/MinIO fixture; never run against a production bucket"]
async fn s3_concurrent_writers_and_cold_backup_restore() -> TestResult {
    use std::sync::atomic::Ordering;
    use std::time::Duration;
    use walgit_store::memory::MemoryStore;
    let run = uuid::Uuid::new_v4().simple().to_string();
    let live = format!("nuggit-p0-{run}/live/");
    let backup = format!("nuggit-p0-{run}/backup/");
    let restored = format!("nuggit-p0-{run}/restored/");
    let truth = local_s3_link(&live).await?;
    assert_eq!(truth.backend(), "s3");
    let a = gate_link(local_s3_link(&live).await?);
    let b = gate_link(local_s3_link(&live).await?);
    let sa = Server::start_with_link(MemoryStore::shared(), a.clone(), isolated_cfg).await?;
    let sb = Server::start_with_link(MemoryStore::shared(), b.clone(), isolated_cfg).await?;
    sa.put_repo("t", "real").await?;
    let src = TestRepo::synthetic(1, 1)?;
    git_in(&src, &["branch", "-M", "main"])?;
    let url_a = sa.repo_url("t", "real");
    let url_b = sb.repo_url("t", "real");
    git_in(&src, &["push", &url_a, "main"])?;
    let base = git_in(&src, &["rev-parse", "HEAD"])?.trim().to_owned();
    // Distinct clones and server handles, both advertising the same old ref.
    let work_a = tempfile::tempdir()?;
    let work_b = tempfile::tempdir()?;
    for (dir, url, label) in [
        (work_a.path(), &url_a, "writer-a"),
        (work_b.path(), &url_b, "writer-b"),
    ] {
        git_in(dir, &["clone", "--branch", "main", url, "."])?;
        git_in(dir, &["config", "user.email", "fixture@example.invalid"])?;
        git_in(dir, &["config", "user.name", "Fixture"])?;
        git_in(dir, &["config", "commit.gpgsign", "false"])?;
        std::fs::write(dir.join("winner.txt"), label)?;
        git_in(dir, &["add", "winner.txt"])?;
        git_in(dir, &["commit", "-m", label])?;
    }
    let tip_a = git_in(work_a.path(), &["rev-parse", "HEAD"])?
        .trim()
        .to_owned();
    let tip_b = git_in(work_b.path(), &["rev-parse", "HEAD"])?
        .trim()
        .to_owned();
    assert_ne!(tip_a, tip_b);
    a.armed.store(true, Ordering::SeqCst);
    b.armed.store(true, Ordering::SeqCst);
    let lease = format!("--force-with-lease=refs/heads/main:{base}");
    let launch = |dir: std::path::PathBuf, url: String, lease: String| {
        tokio::task::spawn_blocking(move || {
            Command::new("git")
                .current_dir(dir)
                .args(["push", &lease, &url, "main"])
                .output()
        })
    };
    let pa = launch(work_a.path().to_owned(), url_a, lease.clone());
    let pb = launch(work_b.path().to_owned(), url_b, lease);
    let entered = tokio::time::timeout(Duration::from_secs(25), async {
        tokio::join!(a.entered.notified(), b.entered.notified());
    })
    .await;
    // Release even on timeout so no test process remains blocked.
    a.resume.notify_one();
    b.resume.notify_one();
    entered?;
    let (ra, rb) =
        tokio::time::timeout(Duration::from_secs(30), async { tokio::join!(pa, pb) }).await?;
    let (ra, rb) = (ra??, rb??);
    assert_ne!(
        ra.status.success(),
        rb.status.success(),
        "expected exactly one winner: A={} B={}",
        String::from_utf8_lossy(&ra.stderr),
        String::from_utf8_lossy(&rb.stderr)
    );
    let winner = if ra.status.success() { tip_a } else { tip_b };
    let cold = Server::start_with_link(
        MemoryStore::shared(),
        local_s3_link(&live).await?,
        isolated_cfg,
    )
    .await?;
    let refs = cold.ls_remote("t", "real").await?;
    assert!(refs.contains(&format!("{winner}\trefs/heads/main")));
    // Policy state and checkpoint must survive copying into another namespace.
    let client = reqwest::Client::new();
    let policy_url = format!("{}/t/real/policy", cold.base_url);
    assert_eq!(
        client
            .put(&policy_url)
            .body(PROTECT_MAIN)
            .send()
            .await?
            .status(),
        204
    );
    let id = walgit_git::RepoId::new("t", "real")?;
    let handle = cold.state.registry.open(&id).await?;
    handle.sync_refs().await?;
    let cp = handle.write_checkpoint().await?;
    assert!(cp.seq >= 2);
    let archived = local_s3_link(&backup).await?;
    let destination = local_s3_link(&restored).await?;
    let copied = copy_quiescent_repo(&truth, &archived, "repos/t/real/").await?;
    assert_eq!(
        copied,
        copy_quiescent_repo(&archived, &destination, "repos/t/real/").await?
    );
    let recovered =
        Server::start_with_link(MemoryStore::shared(), destination, isolated_cfg).await?;
    assert_eq!(recovered.ls_remote("t", "real").await?, refs);
    let clone = tempfile::tempdir()?;
    git_in(
        clone.path(),
        &[
            "clone",
            "--branch",
            "main",
            &recovered.repo_url("t", "real"),
            ".",
        ],
    )?;
    assert_eq!(git_in(clone.path(), &["rev-parse", "HEAD"])?.trim(), winner);
    git_in(clone.path(), &["fsck", "--full"])?;
    let before_policy: serde_json::Value = client
        .get(&policy_url)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let after_policy: serde_json::Value = client
        .get(format!("{}/t/real/policy", recovered.base_url))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(before_policy, after_policy);
    let recovered_handle = recovered.state.registry.open(&id).await?;
    assert_eq!(
        handle.policy_snapshot().await?,
        recovered_handle.policy_snapshot().await?
    );
    assert_eq!(
        recovered_handle.manifest().head_seq,
        handle.manifest().head_seq
    );
    eprintln!(
        "actual S3 CAS: one winner, one loser; checkpoint {}; {copied} byte-exact objects copied via backup to cold namespace; Git fsck passed",
        cp.seq
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn policy_revision_changes_even_for_identical_json_and_clear() -> TestResult {
    let server = Server::start_with_tweak(isolated_cfg).await?;
    server.put_repo("t", "revision").await?;
    let id = walgit_git::RepoId::new("t", "revision")?;
    let h = server.state.registry.open(&id).await?;
    assert!(h.policy_snapshot().await?.is_none());
    let p = walgit_server::policy::parse_document(PROTECT_MAIN.as_bytes())?;
    assert_eq!(walgit_server::policy::save(&h, &p).await?, 1);
    let one = h.policy_snapshot().await?.unwrap();
    assert_eq!(walgit_server::policy::save(&h, &p).await?, 2);
    let two = h.policy_snapshot().await?.unwrap();
    assert_eq!(one.json, two.json);
    assert_eq!((one.revision, two.revision), (1, 2));
    assert_eq!(walgit_server::policy::clear(&h).await?, 3);
    let three = h.policy_snapshot().await?.unwrap();
    assert_eq!(three.revision, 3);
    assert!(three.json.is_none());
    h.sync_refs().await?;
    assert_eq!(
        h.manifest().head_seq,
        0,
        "policy changes are not ref events"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn legacy_external_policy_requires_explicit_migration() -> TestResult {
    use walgit_store::{ObjectStoreExt, PutMode};
    let server = Server::start_with_tweak(isolated_cfg).await?;
    server.put_repo("t", "legacy").await?;
    let id = walgit_git::RepoId::new("t", "legacy")?;
    let h = server.state.registry.open(&id).await?;
    h.store()
        .put_bytes(
            "policy.json",
            PROTECT_MAIN.as_bytes().to_vec(),
            PutMode::Create,
        )
        .await?;
    let err = h
        .policy_snapshot()
        .await
        .expect_err("unmigrated legacy policy must fail closed");
    assert!(err.to_string().contains("explicit administrator migration"));
    let document = walgit_server::policy::parse_document(PROTECT_MAIN.as_bytes())?;
    assert_eq!(walgit_server::policy::save(&h, &document).await?, 1);
    let (effective, revision) =
        walgit_server::policy::load_effective(&h, walgit_config::AuthMode::Token).await?;
    assert_eq!(effective, document);
    assert_eq!(revision.unwrap().revision, 1);
    assert!(
        h.store().exists("policy.json").await?,
        "legacy evidence preserved"
    );
    Ok(())
}

#[tokio::test]
async fn new_manifest_rejects_legacy_unframed_decoder() -> TestResult {
    use walgit_store::ObjectStoreExt;
    let server = Server::start_with_tweak(isolated_cfg).await?;
    server.put_repo("t", "compat").await?;
    let id = walgit_git::RepoId::new("t", "compat")?;
    let h = server.state.registry.open(&id).await?;
    let (_, raw) = h.store().get_bytes("manifest.pb").await?.expect("manifest");
    assert!(
        <walgit_proto::v1::Manifest as prost::Message>::decode(raw.as_ref()).is_err(),
        "pre-fence protobuf reader can decode and rewrite this manifest"
    );
    Ok(())
}

#[tokio::test]
async fn legacy_manifest_migration_rejects_stale_writer() -> TestResult {
    use prost::Message;
    use walgit_store::{ObjectStoreExt, PutMode};
    let server = Server::start_with_tweak(isolated_cfg).await?;
    let id = walgit_git::RepoId::new("t", "legacy-wire")?;
    let scoped = walgit_store::Prefixed::new(server.store.clone(), id.store_prefix());
    let legacy = walgit_proto::v1::Manifest {
        format_version: 1,
        repo: id.to_string(),
        object_format: "sha1".into(),
        revision: 3,
        policy: Some(walgit_proto::v1::RepoPolicyState {
            revision: 1,
            json: Some(PROTECT_MAIN.into()),
        }),
        ..Default::default()
    };
    let raw = legacy.encode_to_vec();
    let meta = scoped
        .put_bytes("manifest.pb", raw.clone(), PutMode::Create)
        .await?;
    assert!(
        server.state.registry.open(&id).await.is_err(),
        "normal v2 open must fail closed"
    );
    let upgraded = walgit_proto::manifest::upgrade_legacy(&raw, &id.to_string())?;
    let migrated = scoped
        .put_bytes(
            "manifest.pb",
            walgit_proto::manifest::encode(&upgraded),
            PutMode::Update(meta.version.clone()),
        )
        .await?;
    assert_ne!(migrated.version, meta.version);
    assert!(matches!(
        scoped
            .put_bytes("manifest.pb", raw, PutMode::Update(meta.version))
            .await,
        Err(walgit_store::StoreError::PreconditionFailed { .. })
    ));
    let h = server.state.registry.open(&id).await?;
    assert_eq!(h.policy_snapshot().await?, legacy.policy);
    assert_eq!(h.manifest().revision, 4);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn policy_revocation_survives_maintenance_cas_retries() -> TestResult {
    use std::sync::atomic::Ordering;
    use std::time::Duration;
    for operation in ["checkpoint", "annotation", "compaction"] {
        let truth = walgit_store::memory::MemoryStore::shared();
        let gate = gate_link(truth.clone());
        let config = |c: &mut walgit_config::Config| {
            isolated_cfg(c);
            c.git.commit_graph = false;
        };
        let writer = Server::start_with_link(truth.clone(), gate.clone(), config).await?;
        let admin = Server::start_with_store_and_tweak(truth, config).await?;
        writer.put_repo("t", operation).await?;
        let src = TestRepo::synthetic(1, 1)?;
        git_in(&src, &["branch", "-M", "main"])?;
        let url = writer.repo_url("t", operation);
        git_in(&src, &["push", &url, "main"])?;
        git_in(&src, &["commit", "--allow-empty", "-m", "second"])?;
        git_in(&src, &["push", &url, "main"])?;
        let refs = admin.ls_remote("t", operation).await?;
        let id = walgit_git::RepoId::new("t", operation)?;
        let h = writer.state.registry.open(&id).await?;
        drop(h.sync().await?);
        let policy = format!("{}/t/{operation}/policy", admin.base_url);
        let client = reqwest::Client::new();
        assert_eq!(
            client
                .put(&policy)
                .body(r#"{"version":1,"rules":[]}"#)
                .send()
                .await?
                .status(),
            204
        );
        drop(h.sync_refs().await?);
        let maint = h.clone();
        let task = match operation {
            "checkpoint" => {
                gate.armed.store(true, Ordering::SeqCst);
                tokio::spawn(async move { maint.write_checkpoint().await.map(|_| ()) })
            }
            "annotation" => {
                let pack = h.manifest().packs[0].clone();
                let checksum = gix_hash::ObjectId::from_hex(pack.checksum.as_bytes())?;
                h.local().write_pack_commit_graph(&checksum, false).await?;
                let side = h
                    .local()
                    .pack_path(&checksum)
                    .with_extension("commit-graph");
                gate.armed.store(true, Ordering::SeqCst);
                tokio::spawn(async move {
                    maint
                        .annotate_pack(&pack.checksum, None, None, Some(side))
                        .await
                        .map(|_| ())
                })
            }
            "compaction" => {
                let r = h
                    .local()
                    .repack(walgit_git::RepackOptions {
                        mode: walgit_git::RepackMode::Full,
                        write_bitmap: false,
                        write_midx: false,
                        keep: vec![],
                    })
                    .await?;
                let pack = r.new_packs[0].clone();
                gate.armed.store(true, Ordering::SeqCst);
                tokio::spawn(
                    async move { maint.publish_compact(pack, r.removed, 2).await.map(|_| ()) },
                )
            }
            _ => unreachable!(),
        };
        let entered = tokio::time::timeout(Duration::from_secs(15), gate.entered.notified()).await;
        if entered.is_err() {
            gate.resume.notify_one();
        }
        entered?;
        let revoke = client.put(&policy).body(PROTECT_MAIN).send().await;
        gate.resume.notify_one();
        assert_eq!(revoke?.status(), 204);
        tokio::time::timeout(Duration::from_secs(20), task).await???;
        let state = h.policy_snapshot().await?.expect("policy");
        assert_eq!(state.revision, 2, "{operation} overwrote the revocation");
        assert_eq!(
            walgit_server::policy::parse_document(state.json.as_ref().unwrap().as_bytes())?,
            walgit_server::policy::parse_document(PROTECT_MAIN.as_bytes())?
        );
        assert_eq!(admin.ls_remote("t", operation).await?, refs);
        eprintln!("maintenance {operation}: committed policy revision 2 retained");
    }
    Ok(())
}

/// Annotation with no new side files isolates one manifest publication:
/// after the initial freshness GET a proven pair needs only a conditional PUT. A stale pair
/// must still fail against the backend CAS, then retry on a fresh manifest.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn coherent_manifest_pair_avoids_redundant_get() -> TestResult {
    use std::sync::atomic::Ordering;
    use walgit_store::{fault::FaultStore, memory::MemoryStore};
    let truth = MemoryStore::shared();
    let link = FaultStore::new(truth.clone(), "manifest-pair", 19);
    let cfg = |c: &mut walgit_config::Config| {
        isolated_cfg(c);
        c.git.commit_graph = false;
        c.wal.prefetch_packs = false;
    };
    let writer = Server::start_with_link(truth.clone(), link.clone(), cfg).await?;
    let admin = Server::start_with_store_and_tweak(truth, cfg).await?;
    writer.put_repo("t", "cas-pair").await?;
    let src = TestRepo::synthetic(1, 1)?;
    git_in(&src, &["branch", "-M", "main"])?;
    let url = writer.repo_url("t", "cas-pair");
    git_in(&src, &["push", &url, "main"])?;
    let id = walgit_git::RepoId::new("t", "cas-pair")?;
    let handle = writer.state.registry.open(&id).await?;
    drop(handle.sync().await?);
    let checksum = handle.manifest().packs[0].checksum.clone();
    let before = link.stats().ops.load(Ordering::SeqCst);
    handle.annotate_pack(&checksum, None, None, None).await?;
    let calls = link.stats().ops.load(Ordering::SeqCst) - before;
    assert_eq!(
        calls, 2,
        "one initial freshness GET and one conditional PUT, no redundant GET"
    );
    let admin_handle = admin.state.registry.open(&id).await?;
    let rev = admin_handle
        .publish_policy(Some(PROTECT_MAIN.into()))
        .await?;
    // The stale cached pair cannot overwrite the newly committed policy.
    handle.annotate_pack(&checksum, None, None, None).await?;
    let policy = handle.policy_snapshot().await?.expect("policy retained");
    assert_eq!(policy.revision, rev);
    assert_eq!(policy.json.as_deref(), Some(PROTECT_MAIN));
    Ok(())
}

async fn concurrent_publish_after_cas(store: walgit_store::DynStore, lose_ack: bool) -> TestResult {
    use std::sync::atomic::Ordering;
    use std::time::Duration;
    use walgit_store::{ObjectStoreExt, memory::MemoryStore};
    let gate = gate_link(store.clone());
    let writer = Server::start_with_link(MemoryStore::shared(), gate.clone(), isolated_cfg).await?;
    let other = Server::start_with_link(MemoryStore::shared(), store.clone(), isolated_cfg).await?;
    writer.put_repo("t", "lost-ack").await?;
    let src = TestRepo::synthetic(1, 1)?;
    git_in(&src, &["branch", "-M", "main"])?;
    let url = writer.repo_url("t", "lost-ack");
    git_in(&src, &["push", &url, "main"])?;
    let id = walgit_git::RepoId::new("t", "lost-ack")?;
    let handle = writer.state.registry.open(&id).await?;
    git_in(&src, &["commit", "--allow-empty", "-m", "lost-ack"])?;
    let tip = git_in(&src, &["rev-parse", "HEAD"])?.trim().to_owned();
    gate.lose_after_commit.store(lose_ack, Ordering::SeqCst);
    gate.hold_success.store(!lose_ack, Ordering::SeqCst);
    gate.armed.store(true, Ordering::SeqCst);
    let dir = src.dir.clone();
    let push = tokio::task::spawn_blocking(move || {
        Command::new("git")
            .current_dir(dir)
            .args(["push", &url, "main"])
            .output()
    });
    tokio::time::timeout(Duration::from_secs(20), gate.entered.notified()).await?;
    // Second server observes committed first push and advances WAL before
    // the first publisher receives its ambiguous response.
    let second = other.repo_url("t", "lost-ack");
    let advance = git_in(&src, &["push", &second, "main:refs/heads/other"]);
    let sync = if !lose_ack && advance.is_ok() {
        handle.sync_refs().await.map(|guard| drop(guard))
    } else {
        Ok(())
    };
    gate.resume.notify_one();
    advance?;
    sync?;
    let outcome = tokio::time::timeout(Duration::from_secs(30), push).await???;
    assert!(
        outcome.status.success(),
        "committed push not acknowledged: {}",
        String::from_utf8_lossy(&outcome.stderr)
    );
    let (meta, raw) = store
        .get_bytes("repos/t/lost-ack/manifest.pb")
        .await?
        .context("manifest")?;
    let truth = walgit_proto::manifest::decode(&raw)?;
    assert_eq!(
        handle.applied_seq(),
        truth.head_seq,
        "advertised manifest not fully replayed"
    );
    assert_eq!(handle.manifest().as_ref(), &truth);
    assert_eq!(handle.manifest_version(), Some(meta.version));
    let refs = writer.ls_remote("t", "lost-ack").await?;
    assert!(refs.contains(&format!("{tip}\trefs/heads/main")));
    assert!(refs.contains(&format!("{tip}\trefs/heads/other")));
    let cold = Server::start_with_link(MemoryStore::shared(), store, isolated_cfg).await?;
    let clone = tempfile::tempdir()?;
    git_in(
        clone.path(),
        &[
            "clone",
            "--branch",
            "main",
            &cold.repo_url("t", "lost-ack"),
            ".",
        ],
    )?;
    git_in(clone.path(), &["fsck", "--full"])?;
    eprintln!(
        "LOST_ACK_COHERENT head={} refs_replayed=true cold_fsck=true",
        truth.head_seq
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn ambiguous_cas_recovers_concurrent_manifest_and_refs() -> TestResult {
    concurrent_publish_after_cas(walgit_store::memory::MemoryStore::shared(), true).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "requires disposable loopback S3 fixture"]
async fn actual_s3_ambiguous_cas_recovers_concurrent_manifest_and_refs() -> TestResult {
    let store = local_s3_link(&format!("lost-ack-{}/", uuid::Uuid::new_v4().simple())).await?;
    assert_eq!(store.backend(), "s3");
    concurrent_publish_after_cas(store, true).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn successful_cas_does_not_rollback_newer_local_sync() -> TestResult {
    concurrent_publish_after_cas(walgit_store::memory::MemoryStore::shared(), false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn delayed_checkpoint_cannot_regress_retention_floor() -> TestResult {
    use std::{sync::atomic::Ordering, time::Duration};
    use walgit_store::{ObjectStoreExt, memory::MemoryStore};
    let store = MemoryStore::shared();
    let gate = gate_link(store.clone());
    let writer = Server::start_with_link(MemoryStore::shared(), gate.clone(), isolated_cfg).await?;
    let other = Server::start_with_link(MemoryStore::shared(), store.clone(), isolated_cfg).await?;
    writer.put_repo("t", "cp-race").await?;
    let src = TestRepo::synthetic(1, 1)?;
    git_in(&src, &["branch", "-M", "main"])?;
    git_in(&src, &["push", &writer.repo_url("t", "cp-race"), "main"])?;
    let id = walgit_git::RepoId::new("t", "cp-race")?;
    let handle = writer.state.registry.open(&id).await?;
    gate.armed.store(true, Ordering::SeqCst);
    let pending = tokio::spawn(async move { handle.write_checkpoint().await });
    tokio::time::timeout(Duration::from_secs(15), gate.entered.notified()).await?;
    let result: TestResult = async {
        let url = other.repo_url("t", "cp-race");
        git_in(&src, &["commit", "--allow-empty", "-m", "second"])?;
        git_in(&src, &["push", &url, "main"])?;
        let h = other.state.registry.open(&id).await?;
        let cp = h.write_checkpoint().await?;
        assert_eq!(cp.seq, 2);
        git_in(&src, &["commit", "--allow-empty", "-m", "third"])?;
        git_in(&src, &["push", &url, "main"])?;
        Ok(())
    }
    .await;
    gate.resume.notify_one();
    result?;
    let cp = tokio::time::timeout(Duration::from_secs(20), pending).await???;
    let (_, bytes) = store
        .get_bytes("repos/t/cp-race/manifest.pb")
        .await?
        .context("manifest")?;
    let manifest = walgit_proto::manifest::decode(&bytes)?;
    assert!(cp.seq >= 2, "checkpoint operation regressed to {}", cp.seq);
    assert!(manifest.checkpoint.as_ref().unwrap().seq >= 2);
    assert!(manifest.min_seq >= 3);
    let cold = Server::start_with_link(MemoryStore::shared(), store, isolated_cfg).await?;
    let clone = tempfile::tempdir()?;
    git_in(
        clone.path(),
        &[
            "clone",
            "--branch",
            "main",
            &cold.repo_url("t", "cp-race"),
            ".",
        ],
    )?;
    git_in(clone.path(), &["fsck", "--full"])?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn settings_lost_ack_is_reconciled() -> TestResult {
    use std::{sync::atomic::Ordering, time::Duration};
    use walgit_store::memory::MemoryStore;
    let store = MemoryStore::shared();
    let gate = gate_link(store.clone());
    let writer = Server::start_with_link(MemoryStore::shared(), gate.clone(), isolated_cfg).await?;
    writer.put_repo("t", "settings-ack").await?;
    let id = walgit_git::RepoId::new("t", "settings-ack")?;
    let handle = writer.state.registry.open(&id).await?;
    gate.lose_after_commit.store(true, Ordering::SeqCst);
    gate.armed.store(true, Ordering::SeqCst);
    let h = handle.clone();
    let publish =
        tokio::spawn(async move { h.publish_settings("", "fixture", "clear settings").await });
    tokio::time::timeout(Duration::from_secs(15), gate.entered.notified()).await?;
    gate.resume.notify_one();
    let revision = tokio::time::timeout(Duration::from_secs(20), publish).await???;
    assert_eq!(revision, 1);
    assert_eq!(handle.settings().unwrap().revision, 1);
    assert_eq!(handle.applied_seq(), 1);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "requires disposable loopback S3 fixture and Python 3"]
async fn actual_s3_wire_lost_conditional_response_recovers_push() -> TestResult {
    use std::time::Duration;
    use walgit_store::{ObjectStoreExt, memory::MemoryStore};
    struct Proxy(std::process::Child);
    impl Drop for Proxy {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let endpoint = std::env::var("NUGGIT_TEST_S3_ENDPOINT")?;
    // Validate and open the direct fixture before starting the proxy.
    let prefix = format!("wire-ack-{}/", uuid::Uuid::new_v4().simple());
    let truth = local_s3_link(&prefix).await?;
    let dir = tempfile::tempdir()?;
    let script =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixture_wire_proxy.py");
    let _proxy = Proxy(
        Command::new("python3")
            .arg(script)
            .arg(&endpoint)
            .arg(dir.path())
            .spawn()?,
    );
    let proxied = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(url) = std::fs::read_to_string(dir.path().join("endpoint")) {
                if url.starts_with("http://127.0.0.1:")
                    && url.rsplit(':').next().unwrap().parse::<u16>().is_ok()
                {
                    break url;
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await?;
    let cfg = walgit_config::StoreConfig {
        backend: walgit_config::StoreBackend::S3,
        bucket: "nuggit-p0-test".into(),
        s3: walgit_config::S3Config {
            endpoint: proxied,
            region: "us-east-1".into(),
            access_key_env: "NUGGIT_TEST_S3_ACCESS_KEY".into(),
            secret_key_env: "NUGGIT_TEST_S3_SECRET_KEY".into(),
            force_path_style: true,
        },
        ..Default::default()
    };
    let link = std::sync::Arc::new(walgit_store::Prefixed::new(
        std::sync::Arc::new(walgit_store::s3::S3Store::new(&cfg).await?),
        prefix,
    ));
    let writer = Server::start_with_link(MemoryStore::shared(), link, isolated_cfg).await?;
    writer.put_repo("t", "wire").await?;
    let src = TestRepo::synthetic(1, 1)?;
    git_in(&src, &["branch", "-M", "main"])?;
    let url = writer.repo_url("t", "wire");
    git_in(&src, &["push", &url, "main"])?;
    git_in(&src, &["commit", "--allow-empty", "-m", "wire lost ack"])?;
    let tip = git_in(&src, &["rev-parse", "HEAD"])?.trim().to_owned();
    std::fs::write(dir.path().join("arm"), b"one conditional response")?;
    git_in(&src, &["push", &url, "main"])?;
    assert_eq!(std::fs::read_to_string(dir.path().join("dropped"))?, "200");
    let (meta, bytes) = truth
        .get_bytes("repos/t/wire/manifest.pb")
        .await?
        .context("manifest")?;
    let manifest = walgit_proto::manifest::decode(&bytes)?;
    assert_eq!(manifest.head_seq, 2);
    let id = walgit_git::RepoId::new("t", "wire")?;
    let handle = writer.state.registry.open(&id).await?;
    assert_eq!(handle.applied_seq(), 2);
    assert_eq!(handle.manifest_version(), Some(meta.version));
    let cold = Server::start_with_link(MemoryStore::shared(), truth, isolated_cfg).await?;
    assert!(
        cold.ls_remote("t", "wire")
            .await?
            .contains(&format!("{tip}\trefs/heads/main"))
    );
    let clone = tempfile::tempdir()?;
    git_in(
        clone.path(),
        &[
            "clone",
            "--branch",
            "main",
            &cold.repo_url("t", "wire"),
            ".",
        ],
    )?;
    git_in(clone.path(), &["fsck", "--full"])?;
    eprintln!("WIRE_LOST_ACK backend=200 client_response_bytes=0 head=2 cold_fsck=true");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn ambiguous_compaction_and_metadata_mutations_reconcile() -> TestResult {
    use std::{sync::atomic::Ordering, time::Duration};
    use walgit_store::{ObjectStoreExt, memory::MemoryStore};
    let store = MemoryStore::shared();
    let gate = gate_link(store.clone());
    let writer = Server::start_with_link(MemoryStore::shared(), gate.clone(), isolated_cfg).await?;
    let other = Server::start_with_link(MemoryStore::shared(), store.clone(), isolated_cfg).await?;
    writer.put_repo("t", "mutation-ack").await?;
    let src = TestRepo::synthetic(1, 1)?;
    git_in(&src, &["branch", "-M", "main"])?;
    let url = writer.repo_url("t", "mutation-ack");
    git_in(&src, &["push", &url, "main"])?;
    git_in(&src, &["commit", "--allow-empty", "-m", "second"])?;
    git_in(&src, &["push", &url, "main"])?;
    let id = walgit_git::RepoId::new("t", "mutation-ack")?;
    let handle = writer.state.registry.open(&id).await?;
    gate.lose_after_commit.store(true, Ordering::SeqCst);
    for operation in ["compaction", "policy", "annotation", "checkpoint"] {
        let h = handle.clone();
        let task = match operation {
            "compaction" => {
                drop(h.sync_full().await?);
                let result = h
                    .local()
                    .repack(walgit_git::RepackOptions {
                        mode: walgit_git::RepackMode::Full,
                        write_bitmap: false,
                        write_midx: false,
                        keep: vec![],
                    })
                    .await?;
                let pack = result.new_packs[0].clone();
                gate.armed.store(true, Ordering::SeqCst);
                tokio::spawn(
                    async move { h.publish_compact(pack, result.removed, 2).await.map(|_| ()) },
                )
            }
            "policy" => {
                gate.armed.store(true, Ordering::SeqCst);
                tokio::spawn(async move {
                    h.publish_policy(Some(PROTECT_MAIN.into()))
                        .await
                        .map(|_| ())
                })
            }
            "annotation" => {
                let checksum = h.manifest().packs[0].checksum.clone();
                gate.armed.store(true, Ordering::SeqCst);
                tokio::spawn(async move {
                    h.annotate_pack(&checksum, None, None, None)
                        .await
                        .map(|_| ())
                })
            }
            "checkpoint" => {
                gate.armed.store(true, Ordering::SeqCst);
                tokio::spawn(async move { h.write_checkpoint().await.map(|_| ()) })
            }
            _ => unreachable!(),
        };
        tokio::time::timeout(Duration::from_secs(15), gate.entered.notified()).await?;
        let concurrent = if operation == "compaction" {
            git_in(
                &src,
                &[
                    "push",
                    &other.repo_url("t", "mutation-ack"),
                    "main:refs/heads/other",
                ],
            )
            .map(|_| ())
        } else {
            Ok(())
        };
        gate.resume.notify_one();
        concurrent?;
        tokio::time::timeout(Duration::from_secs(20), task).await???;
        let (meta, raw) = store
            .get_bytes("repos/t/mutation-ack/manifest.pb")
            .await?
            .context("manifest")?;
        let truth = walgit_proto::manifest::decode(&raw)?;
        assert_eq!(handle.applied_seq(), truth.head_seq, "{operation}");
        assert_eq!(handle.manifest().as_ref(), &truth, "{operation}");
        assert_eq!(handle.manifest_version(), Some(meta.version), "{operation}");
        eprintln!(
            "MUTATION_ACK {operation} head={} coherent=true",
            truth.head_seq
        );
    }
    let cold = Server::start_with_link(MemoryStore::shared(), store, isolated_cfg).await?;
    let clone = tempfile::tempdir()?;
    git_in(
        clone.path(),
        &[
            "clone",
            "--branch",
            "main",
            &cold.repo_url("t", "mutation-ack"),
            ".",
        ],
    )?;
    git_in(clone.path(), &["fsck", "--full"])?;
    Ok(())
}
