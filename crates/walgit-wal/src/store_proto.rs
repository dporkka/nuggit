//! Manifest envelope reads and ordinary protobuf helpers.
use crate::error::WalError;
use walgit_proto::{keys, manifest, v1::Manifest};
pub use walgit_store::coord::get_message;
use walgit_store::{ObjectMeta, ObjectStoreExt, Prefixed, Version};

pub async fn get_manifest(store: &Prefixed) -> Result<Option<(ObjectMeta, Manifest)>, WalError> {
    store
        .get_bytes(keys::MANIFEST)
        .await?
        .map(|(meta, bytes)| {
            let m = manifest::decode(&bytes).map_err(|e| WalError::Corrupt(e.to_string()))?;
            Ok((meta, m))
        })
        .transpose()
}

pub async fn get_manifest_if_changed(
    store: &Prefixed,
    known: &Version,
) -> Result<Option<(ObjectMeta, Manifest)>, WalError> {
    store
        .get_if_changed(keys::MANIFEST, known)
        .await?
        .map(|(meta, bytes)| {
            let m = manifest::decode(&bytes).map_err(|e| WalError::Corrupt(e.to_string()))?;
            Ok((meta, m))
        })
        .transpose()
}
