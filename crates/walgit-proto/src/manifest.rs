//! Versioned wire envelope for the authoritative repository manifest.
//! The leading zero is an invalid protobuf field tag. Pre-fence readers must
//! fail decoding rather than silently discarding policy state.
use crate::{WAL_FORMAT_VERSION, v1::Manifest};
use prost::Message;

const MAGIC: &[u8] = b"\0NUGGIT-MANIFEST\x02";

#[derive(Debug)]
pub struct FormatError(String);
impl std::fmt::Display for FormatError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for FormatError {}

pub fn encode(m: &Manifest) -> Vec<u8> {
    // Internal callers obtain validated v2 manifests or construct one.
    assert_eq!(m.format_version, WAL_FORMAT_VERSION);
    let mut bytes = Vec::with_capacity(MAGIC.len() + m.encoded_len());
    bytes.extend_from_slice(MAGIC);
    m.encode(&mut bytes).expect("Vec can grow");
    bytes
}

pub fn decode(bytes: &[u8]) -> Result<Manifest, FormatError> {
    let body = bytes.strip_prefix(MAGIC).ok_or_else(|| {
        FormatError(
            "unsupported manifest envelope; offline migration or compatible binary required".into(),
        )
    })?;
    let m = Manifest::decode(body).map_err(|e| FormatError(format!("manifest protobuf: {e}")))?;
    if m.format_version != WAL_FORMAT_VERSION {
        return Err(FormatError(format!(
            "unsupported manifest version {}",
            m.format_version
        )));
    }
    Ok(m)
}

/// Offline migration only. Never called by normal read/publish paths. Legacy
/// inline policy, checkpoint, log ranges and pack references remain intact.
pub fn upgrade_legacy(bytes: &[u8], repo: &str) -> Result<Manifest, FormatError> {
    let mut m =
        Manifest::decode(bytes).map_err(|e| FormatError(format!("legacy manifest: {e}")))?;
    if m.format_version != 1 || m.repo != repo {
        return Err(FormatError(
            "legacy format or repository identity mismatch".into(),
        ));
    }
    m.revision = m
        .revision
        .checked_add(1)
        .ok_or_else(|| FormatError("manifest revision exhausted".into()))?;
    m.format_version = WAL_FORMAT_VERSION;
    Ok(m)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn legacy() -> Manifest {
        Manifest {
            format_version: 1,
            repo: "t/r".into(),
            revision: 7,
            head_seq: 3,
            policy: Some(crate::v1::RepoPolicyState {
                revision: 9,
                json: Some("{}".into()),
            }),
            ..Default::default()
        }
    }
    #[test]
    fn compatibility_envelope_rejects_raw_and_unknown_versions() {
        let old = legacy();
        let raw = old.encode_to_vec();
        assert!(decode(&raw).is_err());
        let new = upgrade_legacy(&raw, "t/r").unwrap();
        let encoded = encode(&new);
        assert!(Manifest::decode(encoded.as_slice()).is_err());
        assert_eq!(decode(&encoded).unwrap(), new);
        assert_eq!(new.policy, old.policy);
        assert_eq!(new.head_seq, old.head_seq);
        assert_eq!(new.revision, 8);
        let mut future = encoded.clone();
        future[MAGIC.len() - 1] = 3;
        assert!(decode(&future).is_err());
        let mut wrong = new.clone();
        wrong.format_version = 3;
        let mut mismatch = MAGIC.to_vec();
        mismatch.extend(wrong.encode_to_vec());
        assert!(decode(&mismatch).is_err());
        assert!(upgrade_legacy(&encoded, "t/r").is_err());
        assert!(upgrade_legacy(&raw, "t/other").is_err());
    }
}
