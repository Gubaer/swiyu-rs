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
    scid: Option<String>,
    domain: String,
    // The optional path component, as a `:`-separated list of path segments.
    path: Option<String>,
}

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum DIDError {
    #[error("DID must start with 'did:webvh:'")]
    MissingPrefix,
    #[error("DID is missing the SCID component")]
    MissingSCID,
    #[error("DID is missing the domain component")]
    MissingDomain,
    #[error(
        "domain must be a fully qualified domain name of ASCII letters, digits and hyphens, optionally followed by %3A and a port; IP addresses are not allowed"
    )]
    InvalidDomain,
    #[error(
        "path must be a ':'-separated list of non-empty segments of ASCII letters, digits, '.', '-', '_' and percent-encoded characters, without '.', '..', slashes or surrounding whitespace"
    )]
    InvalidPath,
    #[error("DID log URL must use https://: {0}")]
    LogUrlNotHttps(String),
    #[error("DID log URL is missing a host: {0}")]
    LogUrlWithoutHost(String),
}

pub type DIDResult<T> = Result<T, DIDError>;

// Splits the domain component at its percent-encoded port separator.
fn split_port(domain: &str) -> (&str, Option<&str>) {
    match domain.split_once("%3A").or(domain.split_once("%3a")) {
        Some((host, port)) => (host, Some(port)),
        None => (domain, None),
    }
}

// Other percent-encoding than that of the port separator is rejected. It is only needed for
// international names, which have an ASCII form (`xn--…`), and it can hide an IP address.
fn is_valid_domain(domain: &str) -> bool {
    let (host, port) = split_port(domain);
    if let Some(port) = port
        && !is_valid_port(port)
    {
        return false;
    }
    if host.len() > 253 {
        return false;
    }
    let Some((_, top_level_label)) = host.rsplit_once('.') else {
        return false;
    };
    // URL parsers read a host whose last label is a number, e.g. `127.0.0.1` or `127.0x1`, as an
    // IP address.
    top_level_label.starts_with(|c: char| c.is_ascii_alphabetic())
        && host.split('.').all(is_valid_domain_label)
}

fn is_valid_port(port: &str) -> bool {
    port.len() <= 5
        && port.bytes().all(|byte| byte.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|number| number > 0)
}

fn is_valid_domain_label(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        && !label.starts_with('-')
        && !label.ends_with('-')
}

fn is_valid_path(path: &str) -> bool {
    path.split(':').all(|segment| {
        decode_path_segment(segment).is_some_and(|decoded| {
            !matches!(decoded.as_str(), "" | "." | "..")
                && !decoded.contains(['/', '\\', '\0'])
                && decoded.trim() == decoded
        })
    })
}

// Percent-decodes a path segment once. `None` if it has a character that a DID must not contain,
// or invalid percent-encoding.
fn decode_path_segment(segment: &str) -> Option<String> {
    let mut decoded = Vec::new();
    let mut bytes = segment.bytes();
    while let Some(byte) = bytes.next() {
        match byte {
            b'%' => {
                let high = char::from(bytes.next()?).to_digit(16)?;
                let low = char::from(bytes.next()?).to_digit(16)?;
                decoded.push((high * 16 + low) as u8);
            }
            b'.' | b'-' | b'_' => decoded.push(byte),
            _ if byte.is_ascii_alphanumeric() => decoded.push(byte),
            _ => return None,
        }
    }
    String::from_utf8(decoded).ok()
}

// Percent-encodes everything but the unreserved characters of RFC 3986.
fn encode_url_segment(segment: &str) -> String {
    let mut encoded = String::new();
    for byte in segment.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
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
        let mut url = match split_port(&self.domain) {
            (host, Some(port)) => format!("https://{host}:{port}"),
            (host, None) => format!("https://{host}"),
        };
        match &self.path {
            Some(path) => {
                for segment in path.split(':') {
                    let decoded = decode_path_segment(segment).expect("the path is valid");
                    url.push('/');
                    url.push_str(&encode_url_segment(&decoded));
                }
            }
            None => url.push_str("/.well-known"),
        }
        url.push_str("/did.jsonl");
        url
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
    fn domains_are_accepted_or_rejected() {
        let longest_label = "a".repeat(63);
        // Four labels of 61 characters and their dots are 248 characters long.
        let long_labels = format!("{}.", "a".repeat(61)).repeat(4);
        for domain in [
            "x.example.com",
            "3m.example.com",
            "Example.COM",
            "xn--jp-cd2fp15c.xn--fsq.jp",
            "10.0.0.1.example",
            "example.com%3A1",
            "example.com%3a65535",
            &format!("{longest_label}.com"),
            &format!("{long_labels}aaaaa"),
        ] {
            assert!(
                DID::try_new(None, domain.into(), None).is_ok(),
                "{domain:?}"
            );
        }
        for domain in [
            "",
            "localhost",
            "127.0.0.1",
            "127.0x1",
            "127%2E0%2E0%2E1",
            "[::1]",
            "ex%61mple.com",
            "user@example.com",
            "exam_ple.com",
            "-a.example.com",
            "a-.example.com",
            "bücher.example.com",
            "example.com#x",
            "example.com/x",
            "example.com?x",
            "example.com%3A",
            "example.com%3A0",
            "example.com%3A+80",
            "example.com%3A000080",
            "example.com%3A65536",
            "example.com%3A80%3A81",
            "example.com%3A80%3a81",
            &format!("a{longest_label}.com"),
            &format!("{long_labels}aaaaaa"),
        ] {
            assert_eq!(
                DID::try_new(None, domain.into(), None),
                Err(DIDError::InvalidDomain),
                "{domain:?}"
            );
        }
    }

    #[test]
    fn paths_are_accepted_or_rejected() {
        for path in ["a", "A-b_c.d:2", "...", "%E7%94%A8", "a%20b", "%252E%252E"] {
            assert!(
                DID::try_new(None, "example.com".into(), Some(path.into())).is_ok(),
                "{path:?}"
            );
        }
        for path in [
            "", "a:", ".", "..", "a:..:b", "%2E", "%2e.", "a%2Fb", "a%5cb", "a%00", "%20a", "a%0A",
            "a/b", "a?b", "a#b", "a b", "a~b", "用", "%", "%4", "%4g", "%+1", "%FF",
        ] {
            assert_eq!(
                DID::try_new(None, "example.com".into(), Some(path.into())),
                Err(DIDError::InvalidPath),
                "{path:?}"
            );
        }
    }

    #[test]
    fn log_url_normalizes_percent_encoding() {
        for (did, url) in [
            (
                "did:webvh:abc123:example.com%3a8443",
                "https://example.com:8443/.well-known/did.jsonl",
            ),
            (
                "did:webvh:abc123:example.com:%e7%94%a8:%41b%2Dc%5Fd%2Ee%7e%20%25",
                "https://example.com/%E7%94%A8/Ab-c_d.e~%20%25/did.jsonl",
            ),
        ] {
            assert_eq!(DID::from_str(did).unwrap().log_url(), url);
        }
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
    fn from_log_url_rejects_a_query() {
        assert_eq!(
            DID::from_log_url("https://example.com/abc?version=1"),
            Err(DIDError::InvalidPath)
        );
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
