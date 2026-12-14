//! SCID (Self-Certifying Identifier) parsing and representation for the did:webvh DID method.
//!
//! A SCID is a base58btc-encoded multihash derived from the DID's inception log entry. It appears
//! as the first component after the method in a `did:webvh` DID and binds the DID to its initial
//! state.

use multihash::Multihash;
use serde_json::Value;
use std::fmt;

pub type SCIDResult<T> = Result<T, SCIDError>;

#[derive(Debug, PartialEq)]
pub enum SCIDError {
    InvalidEncoding(String),
    InvalidMultihash(String),
}

impl fmt::Display for SCIDError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SCIDError::InvalidEncoding(msg) => write!(f, "invalid base58 encoding: {msg}"),
            SCIDError::InvalidMultihash(msg) => write!(f, "invalid multihash: {msg}"),
        }
    }
}

impl std::error::Error for SCIDError {}

/// A SCID (Self-Certifying Identifier) — a base58btc-encoded multihash derived from a DID's
/// inception entry.
#[derive(Debug, Clone, PartialEq)]
pub struct SCID {
    /// Multihash codec code identifying the hash algorithm (e.g. 0x12 = SHA2-256).
    code: u64,
    /// Digest length in bytes as declared in the multihash header.
    size: u8,
    /// Raw digest bytes.
    digest: Vec<u8>,
}

impl SCID {
    /// The multihash codec code identifying the hash algorithm (e.g. 0x12 = SHA2-256).
    /// The full list of codec codes is at <https://github.com/multiformats/multicodec/blob/master/table.csv>.
    pub fn hash_algorithm(&self) -> u64 {
        self.code
    }

    /// The length of the digest in bytes.
    pub fn hash_length(&self) -> usize {
        self.size as usize
    }

    /// The raw digest bytes.
    pub fn raw_hash(&self) -> &[u8] {
        &self.digest
    }
}

impl fmt::Display for SCID {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // safe: digest was validated at construction time
        let mh = Multihash::<64>::wrap(self.code, &self.digest)
            .expect("digest was validated at construction");
        write!(f, "{}", bs58::encode(mh.to_bytes()).into_string())
    }
}

/// Parses a SCID from its base58btc-encoded multihash string representation.
///
/// Returns `SCIDError::InvalidEncoding` if the string is not valid base58btc, or
/// `SCIDError::InvalidMultihash` if the decoded bytes are not a valid multihash.
///
/// # Example
///
/// ```
/// use swiyu_core::didlog::scid::SCID;
/// use multihash_codetable::{Code, MultihashDigest};
///
/// let mh = Code::Sha2_256.digest(b"inception entry data");
/// let encoded = bs58::encode(mh.to_bytes()).into_string();
///
/// let scid = SCID::try_from(encoded.as_str()).unwrap();
/// assert_eq!(scid.hash_algorithm(), 0x12); // SHA2-256
/// assert_eq!(scid.hash_length(), 32);
/// assert_eq!(scid.to_string(), encoded);
/// ```
impl TryFrom<&str> for SCID {
    type Error = SCIDError;

    fn try_from(s: &str) -> Result<Self, Self::Error> {
        let bytes = bs58::decode(s)
            .into_vec()
            .map_err(|e| SCIDError::InvalidEncoding(e.to_string()))?;

        let mh = Multihash::<64>::from_bytes(&bytes)
            .map_err(|e| SCIDError::InvalidMultihash(e.to_string()))?;

        Ok(Self {
            code: mh.code(),
            size: mh.size(),
            digest: mh.digest().to_vec(),
        })
    }
}

impl TryFrom<String> for SCID {
    type Error = SCIDError;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::try_from(s.as_str())
    }
}

/// Derives the SCID from the preliminary genesis log entry, per the did:webvh 1.0 spec.
///
/// The caller must construct `preliminary_entry` as the entry object without its `proof`
/// field (removed — *not* an empty array) where:
/// - `versionId` is the literal placeholder `"{SCID}"`,
/// - every other position that will hold the SCID (the `scid` parameter, the DID `id`,
///   `controller`, verification-method `id`s, ...) is also `"{SCID}"`.
///
/// The function JCS-canonicalises the entry and returns
/// `base58btc(multihash(SHA-256(jcs)))`.
pub fn derive_scid(preliminary_entry: &Value) -> String {
    hash_log_entry(preliminary_entry)
}

/// Derives the entryHash from a fully-resolved log entry, per the did:webvh 1.0 spec.
///
/// The caller must construct `entry` as the entry object without its `proof` field where:
/// - the actual SCID value has been substituted into every SCID position,
/// - `versionId` is the previous entry's `versionId`, or — for the genesis
///   entry — the bare SCID with **no** `"1-"` prefix.
///
/// The function JCS-canonicalises the entry and returns
/// `base58btc(multihash(SHA-256(jcs)))`. Callers compose the final on-disk versionId as
/// `"<n>-<entryHash>"`.
pub fn derive_entry_hash(entry: &Value) -> String {
    hash_log_entry(entry)
}

fn hash_log_entry(value: &Value) -> String {
    use multihash_codetable::{Code, MultihashDigest};
    let jcs = serde_jcs::to_vec(value).expect("JSON value is serialisable to JCS");
    let mh = Code::Sha2_256.digest(&jcs);
    bs58::encode(mh.to_bytes()).into_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use multihash_codetable::{Code, MultihashDigest};

    fn sample_scid_string() -> String {
        let mh = Code::Sha2_256.digest(b"inception entry data");
        bs58::encode(mh.to_bytes()).into_string()
    }

    #[test]
    fn parse_valid_scid() {
        let s = sample_scid_string();
        let scid = SCID::try_from(s.as_str()).unwrap();
        assert_eq!(scid.hash_algorithm(), 0x12); // SHA2-256
        assert_eq!(scid.hash_length(), 32);
        assert_eq!(scid.raw_hash().len(), 32);
    }

    #[test]
    fn to_string_roundtrip() {
        let s = sample_scid_string();
        let scid = SCID::try_from(s.as_str()).unwrap();
        assert_eq!(scid.to_string(), s);
    }

    #[test]
    fn try_from_string_type() {
        let s: SCID = sample_scid_string().try_into().unwrap();
        assert_eq!(s.hash_length(), 32);
    }

    #[test]
    fn try_from_str_type() {
        let s = sample_scid_string();
        let scid: SCID = s.as_str().try_into().unwrap();
        assert_eq!(scid.hash_length(), 32);
    }

    #[test]
    fn invalid_base58() {
        assert!(matches!(
            SCID::try_from("not$valid$base58"),
            Err(SCIDError::InvalidEncoding(_))
        ));
    }

    #[test]
    fn invalid_multihash() {
        // Valid base58 but not a valid multihash.
        let s = bs58::encode(b"not a multihash").into_string();
        assert!(matches!(
            SCID::try_from(s.as_str()),
            Err(SCIDError::InvalidMultihash(_))
        ));
    }

    // Genesis entry generated by DID Toolbox 2.3.0 and accepted by the SWIYU
    // Sandbox (Public Beta). Used as a ground-truth vector for both the SCID
    // derivation and the entryHash derivation.
    const KNOWN_GOOD_LOG: &str = include_str!("../../tests/fixtures/valid_webvh_log.jsonl");
    const KNOWN_GOOD_SCID: &str = "QmeRNdoyWo1JGLpEMBBog8w6ge9DwhifotUfyP9vGG2mV9";
    const KNOWN_GOOD_ENTRY_HASH: &str = "QmWFqC4taZ2MHSHdbiJfQz9WdhW7SvJJ8A1RRMgthJq4wL";

    fn known_good_entry_without_proof() -> Value {
        let mut entry: Value = serde_json::from_str(KNOWN_GOOD_LOG.trim()).expect("fixture parses");
        entry.as_object_mut().unwrap().remove("proof");
        entry
    }

    #[test]
    fn derive_scid_matches_known_good_vector() {
        // versionId = "{SCID}"; every SCID instance replaced with the placeholder.
        let serialised = serde_json::to_string(&known_good_entry_without_proof()).unwrap();
        let with_placeholders = serialised.replace(KNOWN_GOOD_SCID, "{SCID}");
        let mut prelim: Value = serde_json::from_str(&with_placeholders).unwrap();
        prelim["versionId"] = serde_json::json!("{SCID}");

        assert_eq!(derive_scid(&prelim), KNOWN_GOOD_SCID);
    }

    #[test]
    fn derive_entry_hash_matches_known_good_vector() {
        // versionId is the bare SCID (no "1-" prefix), per the genesis rule.
        let mut input = known_good_entry_without_proof();
        input["versionId"] = serde_json::json!(KNOWN_GOOD_SCID);

        assert_eq!(derive_entry_hash(&input), KNOWN_GOOD_ENTRY_HASH);
    }
}
