use std::error::Error;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, de};

const PREFIX: &str = "did:webvh:";

/// The `method` parameter of a did:webvh 1.0 DID log.
pub const METHOD_VERSION: &str = "did:webvh:1.0";

/// Stands in for the SCID before it is known: in the DID of a genesis entry
/// and in its `versionId`.
pub const SCID_PLACEHOLDER: &str = "{SCID}";

/// A DID (Decentralized Identifier) according to the
/// [did:webvh v1.0][did-webvh-v1-0] specification, as used in the Swiss Trust
/// Infrastructure for the Swiss E-ID.
///
/// [did-webvh-v1-0]: https://identity.foundation/didwebvh/v1.0/
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DID {
    /// The Self-Certifying Identifier (SCID) component of the DID, if present.
    scid: Option<String>,
    /// The domain component of the DID.
    domain: String,
    /// The optional path component, as a `:`-separated list of path segments.
    path: Option<String>,
}

#[derive(Debug, PartialEq)]
pub enum DIDError {
    MissingPrefix,
    MissingSCID,
    MissingDomain,
    InvalidDomain,
    InvalidPath,
    LogUrlNotHttps(String),
    LogUrlWithoutHost(String),
}

impl fmt::Display for DIDError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DIDError::MissingPrefix => {
                write!(f, "DID must start with 'did:webvh:'")
            }
            DIDError::MissingSCID => write!(f, "DID is missing the SCID component"),
            DIDError::MissingDomain => write!(f, "DID is missing the domain component"),
            DIDError::InvalidDomain => {
                write!(
                    f,
                    "domain must be a '.'-separated sequence of non-empty segments"
                )
            }
            DIDError::InvalidPath => {
                write!(f, "path must be a ':'-separated list of non-empty segments")
            }
            DIDError::LogUrlNotHttps(url) => write!(f, "DID log URL must use https://: {url}"),
            DIDError::LogUrlWithoutHost(url) => write!(f, "DID log URL is missing a host: {url}"),
        }
    }
}

impl Error for DIDError {}

pub type DIDResult<T> = Result<T, DIDError>;

fn is_valid_domain(domain: &str) -> bool {
    !domain.is_empty() && domain.split('.').all(|seg| !seg.is_empty())
}

fn is_valid_path(path: &str) -> bool {
    !path.is_empty() && path.split(':').all(|seg| !seg.is_empty())
}

impl DID {
    /// Creates a `did:webvh` DID from its components.
    pub fn try_new(scid: Option<String>, domain: String, path: Option<String>) -> DIDResult<Self> {
        if !is_valid_domain(&domain) {
            return Err(DIDError::InvalidDomain);
        }
        if let Some(ref p) = path
            && !is_valid_path(p)
        {
            return Err(DIDError::InvalidPath);
        }
        Ok(DID { scid, domain, path })
    }

    pub fn scid(&self) -> Option<&str> {
        self.scid.as_deref()
    }

    pub fn domain(&self) -> &str {
        &self.domain
    }

    pub fn path(&self) -> Option<&str> {
        self.path.as_deref()
    }

    /// The last path segment. For a DID hosted on the SWIYU identifier
    /// registry this is the identifier entry's UUID.
    pub fn registry_identifier(&self) -> Option<&str> {
        let path = self.path.as_deref()?;
        match path.rsplit_once(':') {
            Some((_, last)) => Some(last),
            None => Some(path),
        }
    }

    /// The DID, still without SCID, whose log is served at `url`: the inverse
    /// of [`DID::log_url`]. A trailing `did.jsonl` and the `/.well-known`
    /// root are not part of the DID; a port is percent-encoded.
    pub fn from_log_url(url: &str) -> DIDResult<Self> {
        let rest = url
            .strip_prefix("https://")
            .ok_or_else(|| DIDError::LogUrlNotHttps(url.to_string()))?;
        let (host, path) = match rest.split_once('/') {
            Some((host, path)) => (host, path),
            None => (rest, ""),
        };
        if host.is_empty() {
            return Err(DIDError::LogUrlWithoutHost(url.to_string()));
        }
        // The port separator must not be read as the DID's `:` separator.
        let domain = host.replacen(':', "%3A", 1);

        let mut segments: Vec<&str> = path
            .split('/')
            .filter(|segment| !segment.is_empty())
            .collect();
        if segments.last() == Some(&"did.jsonl") {
            segments.pop();
        }
        let path = if segments.is_empty() || segments == [".well-known"] {
            None
        } else {
            Some(segments.join(":"))
        };
        DID::try_new(None, domain, path)
    }

    /// This DID with `scid` as its SCID.
    pub fn with_scid(self, scid: String) -> Self {
        DID {
            scid: Some(scid),
            ..self
        }
    }

    /// HTTPS URL where the DID's `did.jsonl` log is served.
    pub fn log_url(&self) -> String {
        let host = self.domain.replace("%3A", ":");
        match &self.path {
            Some(p) => {
                let segments = p.replace(':', "/");
                format!("https://{host}/{segments}/did.jsonl")
            }
            None => format!("https://{host}/.well-known/did.jsonl"),
        }
    }
}

impl fmt::Display for DID {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scid = self.scid.as_deref().unwrap_or(SCID_PLACEHOLDER);
        write!(f, "{PREFIX}{scid}:{}", self.domain)?;
        if let Some(path) = &self.path {
            write!(f, ":{path}")?;
        }
        Ok(())
    }
}

impl FromStr for DID {
    type Err = DIDError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let rest = s.strip_prefix(PREFIX).ok_or(DIDError::MissingPrefix)?;

        // Format after stripping prefix: {SCID}:{domain}[:{path_segments}]
        // splitn(3) keeps the full path (including any embedded colons) in the third slot.
        let mut parts = rest.splitn(3, ':');

        let scid_raw = parts.next().ok_or(DIDError::MissingSCID)?;
        let scid = if scid_raw.is_empty() {
            None
        } else {
            Some(scid_raw.to_string())
        };

        let domain_str = parts
            .next()
            .filter(|s| !s.is_empty())
            .ok_or(DIDError::MissingDomain)?;

        if !is_valid_domain(domain_str) {
            return Err(DIDError::InvalidDomain);
        }

        let path = match parts.next() {
            Some(p) if !is_valid_path(p) => return Err(DIDError::InvalidPath),
            Some(p) => Some(p.to_string()),
            None => None,
        };

        Ok(Self {
            scid,
            domain: domain_str.to_string(),
            path,
        })
    }
}

// A DID in JSON is its string form.
impl<'de> Deserialize<'de> for DID {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        DID::from_str(&text).map_err(de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webvh_parse_simple() {
        let did = DID::from_str("did:webvh:abc123:example.com").unwrap();
        assert_eq!(did.scid(), Some("abc123"));
        assert_eq!(did.domain(), "example.com");
        assert_eq!(did.path(), None);
    }

    #[test]
    fn webvh_parse_with_path() {
        let did = DID::from_str("did:webvh:abc123:example.com:dids:issuer").unwrap();
        assert_eq!(did.scid(), Some("abc123"));
        assert_eq!(did.domain(), "example.com");
        assert_eq!(did.path(), Some("dids:issuer"));
    }

    #[test]
    fn webvh_parse_with_encoded_port() {
        let did = DID::from_str("did:webvh:abc123:example.com%3A3000:path").unwrap();
        assert_eq!(did.domain(), "example.com%3A3000");
        assert_eq!(did.path(), Some("path"));
    }

    #[test]
    fn webvh_new_valid() {
        let did = DID::try_new(Some("abc".into()), "example.com".into(), None).unwrap();
        assert_eq!(did.to_string(), "did:webvh:abc:example.com");
    }

    #[test]
    fn webvh_display_roundtrip() {
        for s in [
            "did:webvh:abc123:example.com",
            "did:webvh:abc123:example.com:dids:issuer",
            "did:webvh:abc123:example.com%3A3000:path",
        ] {
            assert_eq!(DID::from_str(s).unwrap().to_string(), s);
        }
    }

    // --- shared error cases ---

    #[test]
    fn parse_wrong_method() {
        assert_eq!(
            DID::from_str("did:web:example.com").unwrap_err(),
            DIDError::MissingPrefix
        );
    }

    #[test]
    fn did_tdw_is_rejected() {
        assert_eq!(
            DID::from_str("did:tdw:abc123:example.com").unwrap_err(),
            DIDError::MissingPrefix
        );
    }

    #[test]
    fn parse_missing_domain() {
        assert_eq!(
            DID::from_str("did:webvh:abc123").unwrap_err(),
            DIDError::MissingDomain
        );
    }

    #[test]
    fn parse_invalid_domain_empty_segment() {
        assert_eq!(
            DID::from_str("did:webvh:abc123:example..com").unwrap_err(),
            DIDError::InvalidDomain
        );
    }

    #[test]
    fn parse_invalid_domain_trailing_dot() {
        assert_eq!(
            DID::from_str("did:webvh:abc123:example.com.").unwrap_err(),
            DIDError::InvalidDomain
        );
    }

    #[test]
    fn parse_invalid_path_empty_segment() {
        assert_eq!(
            DID::from_str("did:webvh:abc123:example.com:dids::issuer").unwrap_err(),
            DIDError::InvalidPath
        );
    }

    #[test]
    fn new_invalid_domain() {
        assert_eq!(
            DID::try_new(None, "example..com".into(), None).unwrap_err(),
            DIDError::InvalidDomain
        );
    }

    #[test]
    fn new_invalid_path() {
        assert_eq!(
            DID::try_new(None, "example.com".into(), Some(":bad".into())).unwrap_err(),
            DIDError::InvalidPath
        );
    }

    #[test]
    fn from_str() {
        let did: DID = "did:webvh:abc123:example.com".parse().unwrap();
        assert_eq!(did.domain(), "example.com");
    }

    #[test]
    fn registry_identifier_is_the_last_path_segment() {
        let did = DID::from_str(
            "did:webvh:QmScid:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:2b8e9049-1505-49a7-bcc1-a2bc73a987b8",
        )
        .unwrap();
        assert_eq!(
            did.registry_identifier(),
            Some("2b8e9049-1505-49a7-bcc1-a2bc73a987b8")
        );
    }

    #[test]
    fn registry_identifier_of_a_single_segment_path() {
        let did = DID::from_str("did:webvh:QmScid:example.com:alice").unwrap();
        assert_eq!(did.registry_identifier(), Some("alice"));
    }

    #[test]
    fn registry_identifier_is_none_without_a_path() {
        let did = DID::from_str("did:webvh:QmScid:example.com").unwrap();
        assert_eq!(did.registry_identifier(), None);
    }

    #[test]
    fn log_url_well_known_when_path_absent() {
        let did: DID = "did:webvh:abc123:example.com".parse().unwrap();
        assert_eq!(did.log_url(), "https://example.com/.well-known/did.jsonl");
    }

    #[test]
    fn log_url_with_single_path_segment() {
        let did: DID = "did:webvh:abc123:example.com:dids".parse().unwrap();
        assert_eq!(did.log_url(), "https://example.com/dids/did.jsonl");
    }

    #[test]
    fn log_url_with_multi_segment_path() {
        let did: DID = "did:webvh:abc123:example.com:api:v1:did:fce949f2"
            .parse()
            .unwrap();
        assert_eq!(
            did.log_url(),
            "https://example.com/api/v1/did/fce949f2/did.jsonl"
        );
    }

    #[test]
    fn log_url_decodes_percent_encoded_port() {
        let did: DID = "did:webvh:abc123:example.com%3A8443:api:v1"
            .parse()
            .unwrap();
        assert_eq!(did.log_url(), "https://example.com:8443/api/v1/did.jsonl");
    }

    #[test]
    fn from_log_url_inverts_log_url() {
        for text in [
            "did:webvh:QmScid:example.com:dids",
            "did:webvh:QmScid:example.com",
            "did:webvh:QmScid:example.com%3A8443:api:v1:did:67851597",
        ] {
            let did = DID::from_str(text).unwrap();
            let from_url = DID::from_log_url(&did.log_url()).unwrap();
            assert_eq!(from_url.with_scid("QmScid".into()), did);
        }
    }

    #[test]
    fn from_log_url_accepts_a_url_without_did_jsonl() {
        let did = DID::from_log_url("https://example.com/api/v1/did/abc/").unwrap();
        assert_eq!(did.path(), Some("api:v1:did:abc"));
        assert_eq!(did.scid(), None);
    }

    #[test]
    fn from_log_url_rejects_other_schemes_and_missing_hosts() {
        assert!(matches!(
            DID::from_log_url("http://example.com/did.jsonl"),
            Err(DIDError::LogUrlNotHttps(_))
        ));
        assert!(matches!(
            DID::from_log_url("https:///did.jsonl"),
            Err(DIDError::LogUrlWithoutHost(_))
        ));
    }
}
