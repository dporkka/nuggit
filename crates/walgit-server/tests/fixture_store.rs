#![allow(dead_code)]
//! Isolated loopback S3 acceptance helpers; no production endpoint or credentials.
// This fixture intentionally refuses remote endpoints and arbitrary bucket
// names. It creates fresh namespaces on a disposable local S3 server.
pub async fn local_s3_link(prefix: &str) -> anyhow::Result<walgit_store::DynStore> {
    local_s3_link_at(prefix, "NUGGIT_TEST_S3_ENDPOINT").await
}

pub async fn local_s3_link_at(
    prefix: &str,
    endpoint_env: &str,
) -> anyhow::Result<walgit_store::DynStore> {
    let endpoint = std::env::var(endpoint_env)?;
    let url = reqwest::Url::parse(&endpoint)?;
    anyhow::ensure!(
        url.scheme() == "http"
            && url.host_str() == Some("127.0.0.1")
            && url.port().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.path() == "/"
            && url.query().is_none()
            && url.fragment().is_none(),
        "S3 acceptance requires an isolated loopback endpoint"
    );
    let cfg = walgit_config::StoreConfig {
        backend: walgit_config::StoreBackend::S3,
        bucket: "nuggit-p0-test".into(),
        s3: walgit_config::S3Config {
            endpoint,
            region: "us-east-1".into(),
            access_key_env: "NUGGIT_TEST_S3_ACCESS_KEY".into(),
            secret_key_env: "NUGGIT_TEST_S3_SECRET_KEY".into(),
            force_path_style: true,
        },
        ..Default::default()
    };
    let backend: walgit_store::DynStore =
        std::sync::Arc::new(walgit_store::s3::S3Store::new(&cfg).await?);
    Ok(std::sync::Arc::new(walgit_store::Prefixed::new(
        backend,
        prefix.to_string(),
    )))
}

pub async fn copy_quiescent_repo(
    source: &walgit_store::DynStore,
    dest: &walgit_store::DynStore,
    repo_prefix: &str,
) -> anyhow::Result<usize> {
    use futures::TryStreamExt;
    use walgit_store::{ObjectStoreExt, PutMode};
    let manifest_key = format!("{repo_prefix}manifest.pb");
    let (base, manifest) = source
        .get_bytes(&manifest_key)
        .await?
        .expect("source manifest");
    let mut objects = source
        .list(repo_prefix, None)
        .try_collect::<Vec<_>>()
        .await?;
    objects.sort_by_key(|m| (m.key == manifest_key, m.key.clone()));
    assert!(objects.len() > 3 && objects.len() < 1000);
    let mut total = 0u64;
    for object in &objects {
        total = total.checked_add(object.size).expect("size overflow");
        assert!(
            total <= 32 * 1024 * 1024,
            "fixture exceeded bounded backup budget"
        );
        let (meta, bytes) = source
            .get_bytes(&object.key)
            .await?
            .expect("listed source object");
        assert_eq!(meta.version, object.version, "source changed during copy");
        dest.put_bytes(&object.key, bytes.clone(), PutMode::Create)
            .await?;
        let (_, restored) = dest.get_bytes(&object.key).await?.expect("restored object");
        assert_eq!(bytes, restored, "byte mismatch for {}", object.key);
    }
    let (after, bytes) = source
        .get_bytes(&manifest_key)
        .await?
        .expect("source manifest");
    assert_eq!(
        base.version, after.version,
        "source manifest changed during copy"
    );
    assert_eq!(manifest, bytes);
    assert_eq!(
        dest.list(repo_prefix, None)
            .try_collect::<Vec<_>>()
            .await?
            .len(),
        objects.len()
    );
    Ok(objects.len())
}
