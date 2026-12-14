//! SWIYU trust statements (Trust Protocol 2.0).
//!
//! [`IdentityTrustStatement`] decodes the identity trust statement the SWIYU
//! trust statement issuer publishes to vouch for the real-world entity behind
//! a DID: its name, its state-actor flag and its registry identifiers, plus
//! the JWS parts needed to verify the statement's signature.
//!
//! Pure: no I/O, no async, no signature verification. Fetching from the trust
//! registry and verifying signatures live in the consuming application.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Map, Value};

use crate::statuslist::{StatusListError, StatusListPointer};

/// JWT header `typ` of an identity trust statement.
pub const IDENTITY_TRUST_STATEMENT_TYP: &str = "swiyu-identity-trust-statement+jwt";

/// Accepted `profile_version` prefix: any 1.x of the Swiss Profile Trust.
const PROFILE_VERSION_PREFIX: &str = "swiss-profile-trust:1.";

const SUPPORTED_ALG: &str = "ES256";

const LOCALIZED_ENTITY_NAME_PREFIX: &str = "entity_name#";

#[derive(Debug)]
pub enum IdentityTrustStatementError {
    /// The JWT does not have three dot-separated segments.
    JwtShape {
        got: usize,
    },
    /// A JWT segment is not base64url.
    Base64 {
        segment: &'static str,
        reason: String,
    },
    /// A JWT segment is not a JSON object.
    Json {
        segment: &'static str,
        reason: String,
    },
    /// The header `typ` is not an identity trust statement's.
    UnexpectedTyp(String),
    /// The header `profile_version` is not a Swiss Profile Trust 1.x.
    UnsupportedProfileVersion(String),
    /// The header `alg` is not ES256.
    UnsupportedAlg(String),
    /// The header `kid` has no `#fragment`, so it names no key.
    KidWithoutFragment(String),
    MissingHeaderField(&'static str),
    MissingClaim(String),
    WrongClaimType(String),
    /// `status.status_list` is malformed.
    StatusListPointer(StatusListError),
}

impl fmt::Display for IdentityTrustStatementError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::JwtShape { got } => write!(f, "expected 3 dot-separated parts, got {got}"),
            Self::Base64 { segment, reason } => write!(f, "{segment} not base64url: {reason}"),
            Self::Json { segment, reason } => write!(f, "{segment} not a JSON object: {reason}"),
            Self::UnexpectedTyp(typ) if typ == "vc+sd-jwt" => write!(
                f,
                "typ 'vc+sd-jwt' is a Trust Protocol 1.0 statement, which is no longer supported"
            ),
            Self::UnexpectedTyp(typ) => {
                write!(f, "typ '{typ}' is not '{IDENTITY_TRUST_STATEMENT_TYP}'")
            }
            Self::UnsupportedProfileVersion(version) => write!(
                f,
                "profile_version '{version}' is not supported (expected swiss-profile-trust:1.x)"
            ),
            Self::UnsupportedAlg(alg) => {
                write!(f, "alg '{alg}' is not supported (expected {SUPPORTED_ALG})")
            }
            Self::KidWithoutFragment(kid) => write!(f, "kid '{kid}' has no '#' fragment"),
            Self::MissingHeaderField(name) => write!(f, "missing '{name}' in header"),
            Self::MissingClaim(name) => write!(f, "missing claim '{name}'"),
            Self::WrongClaimType(name) => write!(f, "claim '{name}' has the wrong type"),
            Self::StatusListPointer(error) => write!(f, "status: {error}"),
        }
    }
}

impl std::error::Error for IdentityTrustStatementError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::StatusListPointer(error) => Some(error),
            _ => None,
        }
    }
}

impl From<StatusListError> for IdentityTrustStatementError {
    fn from(error: StatusListError) -> Self {
        Self::StatusListPointer(error)
    }
}

/// An identifier of the subject in a public register, e.g. the Swiss UID
/// (`type` `UID`, `value` `CHE-123.456.789`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryId {
    pub type_: String,
    pub value: String,
}

/// An identity trust statement (Trust Protocol 2.0): the trust statement
/// issuer vouches that the DID in `sub` belongs to the real-world entity
/// `entity_name`.
///
/// Parsing checks the statement's form only. The signature, the issuer, the
/// validity period and the revocation status are the caller's to check;
/// `signing_input` and `signature` carry what the signature check needs.
#[derive(Debug, Clone)]
pub struct IdentityTrustStatement {
    /// Verification method that signed the statement:
    /// `<issuer DID>#<key id>`.
    pub kid: String,
    pub profile_version: String,
    /// The DID the statement is about.
    pub sub: String,
    /// Unique id of the statement.
    pub jti: String,
    /// Issued at, Unix seconds.
    pub iat: u64,
    /// Not valid before, Unix seconds.
    pub nbf: Option<u64>,
    /// Expiry, Unix seconds.
    pub exp: u64,
    /// The default (non-localized) name of the entity.
    pub entity_name: String,
    /// Localized names, keyed by BCP 47 language tag (from the
    /// `entity_name#<tag>` claims).
    pub entity_name_localized: BTreeMap<String, String>,
    /// Whether the subject is a government-approved state actor.
    pub is_state_actor: bool,
    pub registry_ids: Vec<RegistryId>,
    /// Where to check whether the statement has been revoked.
    pub status: StatusListPointer,
    /// `<header>.<payload>` exactly as received: the bytes the issuer signed.
    pub signing_input: String,
    /// The raw signature: for ES256 the 64-byte `r || s` form.
    pub signature: Vec<u8>,
}

impl IdentityTrustStatement {
    /// The DID of the issuer: the `kid` without its `#fragment`.
    pub fn issuer(&self) -> &str {
        match self.kid.split_once('#') {
            Some((did, _)) => did,
            // Parsing rejects a kid without a fragment.
            None => &self.kid,
        }
    }
}

impl FromStr for IdentityTrustStatement {
    type Err = IdentityTrustStatementError;

    fn from_str(jwt: &str) -> Result<Self, Self::Err> {
        let segments: Vec<&str> = jwt.trim().split('.').collect();
        let [header_b64, payload_b64, signature_b64] = segments[..] else {
            return Err(IdentityTrustStatementError::JwtShape {
                got: segments.len(),
            });
        };

        // The header is checked first, so a Trust Protocol 1.0 statement
        // fails on its typ rather than on its SD-JWT disclosures.
        let header = decode_json_object("header", header_b64)?;
        let header_fields = check_header(&header)?;

        let payload = decode_json_object("payload", payload_b64)?;
        let signature = decode_base64("signature", signature_b64)?;

        let status_pointer = payload
            .get("status")
            .ok_or_else(|| IdentityTrustStatementError::MissingClaim("status".into()))?
            .get("status_list")
            .ok_or_else(|| {
                IdentityTrustStatementError::MissingClaim("status.status_list".into())
            })?;

        Ok(Self {
            kid: header_fields.kid,
            profile_version: header_fields.profile_version,
            sub: required_string(&payload, "sub")?,
            jti: required_string(&payload, "jti")?,
            iat: required_u64(&payload, "iat")?,
            nbf: optional_u64(&payload, "nbf")?,
            exp: required_u64(&payload, "exp")?,
            entity_name: required_string(&payload, "entity_name")?,
            entity_name_localized: localized_entity_names(&payload)?,
            is_state_actor: required_bool(&payload, "is_state_actor")?,
            registry_ids: registry_ids(&payload)?,
            status: StatusListPointer::try_from(status_pointer)?,
            signing_input: format!("{header_b64}.{payload_b64}"),
            signature,
        })
    }
}

struct HeaderFields {
    kid: String,
    profile_version: String,
}

fn check_header(header: &Map<String, Value>) -> Result<HeaderFields, IdentityTrustStatementError> {
    let typ = header_string(header, "typ")?;
    if typ != IDENTITY_TRUST_STATEMENT_TYP {
        return Err(IdentityTrustStatementError::UnexpectedTyp(typ));
    }
    let profile_version = header_string(header, "profile_version")?;
    if !profile_version.starts_with(PROFILE_VERSION_PREFIX) {
        return Err(IdentityTrustStatementError::UnsupportedProfileVersion(
            profile_version,
        ));
    }
    let alg = header_string(header, "alg")?;
    if alg != SUPPORTED_ALG {
        return Err(IdentityTrustStatementError::UnsupportedAlg(alg));
    }
    let kid = header_string(header, "kid")?;
    if !kid.contains('#') {
        return Err(IdentityTrustStatementError::KidWithoutFragment(kid));
    }
    Ok(HeaderFields {
        kid,
        profile_version,
    })
}

fn decode_base64(
    segment: &'static str,
    encoded: &str,
) -> Result<Vec<u8>, IdentityTrustStatementError> {
    URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|error| IdentityTrustStatementError::Base64 {
            segment,
            reason: error.to_string(),
        })
}

fn decode_json_object(
    segment: &'static str,
    encoded: &str,
) -> Result<Map<String, Value>, IdentityTrustStatementError> {
    let bytes = decode_base64(segment, encoded)?;
    serde_json::from_slice(&bytes).map_err(|error| IdentityTrustStatementError::Json {
        segment,
        reason: error.to_string(),
    })
}

fn header_string(
    header: &Map<String, Value>,
    name: &'static str,
) -> Result<String, IdentityTrustStatementError> {
    header
        .get(name)
        .and_then(Value::as_str)
        .map(String::from)
        .ok_or(IdentityTrustStatementError::MissingHeaderField(name))
}

fn required_claim<'a>(
    payload: &'a Map<String, Value>,
    name: &str,
) -> Result<&'a Value, IdentityTrustStatementError> {
    payload
        .get(name)
        .ok_or_else(|| IdentityTrustStatementError::MissingClaim(name.to_string()))
}

fn wrong_type(name: &str) -> IdentityTrustStatementError {
    IdentityTrustStatementError::WrongClaimType(name.to_string())
}

fn required_string(
    payload: &Map<String, Value>,
    name: &str,
) -> Result<String, IdentityTrustStatementError> {
    let value = required_claim(payload, name)?;
    value
        .as_str()
        .map(String::from)
        .ok_or_else(|| wrong_type(name))
}

fn required_u64(
    payload: &Map<String, Value>,
    name: &str,
) -> Result<u64, IdentityTrustStatementError> {
    let value = required_claim(payload, name)?;
    value.as_u64().ok_or_else(|| wrong_type(name))
}

fn optional_u64(
    payload: &Map<String, Value>,
    name: &str,
) -> Result<Option<u64>, IdentityTrustStatementError> {
    match payload.get(name) {
        None => Ok(None),
        Some(value) => value.as_u64().map(Some).ok_or_else(|| wrong_type(name)),
    }
}

fn required_bool(
    payload: &Map<String, Value>,
    name: &str,
) -> Result<bool, IdentityTrustStatementError> {
    let value = required_claim(payload, name)?;
    value.as_bool().ok_or_else(|| wrong_type(name))
}

fn localized_entity_names(
    payload: &Map<String, Value>,
) -> Result<BTreeMap<String, String>, IdentityTrustStatementError> {
    let mut names = BTreeMap::new();
    for (claim, value) in payload {
        let Some(language_tag) = claim.strip_prefix(LOCALIZED_ENTITY_NAME_PREFIX) else {
            continue;
        };
        let name = value.as_str().ok_or_else(|| wrong_type(claim))?;
        names.insert(language_tag.to_string(), name.to_string());
    }
    Ok(names)
}

fn registry_ids(
    payload: &Map<String, Value>,
) -> Result<Vec<RegistryId>, IdentityTrustStatementError> {
    let Some(value) = payload.get("registry_ids") else {
        return Ok(Vec::new());
    };
    let entries = value.as_array().ok_or_else(|| wrong_type("registry_ids"))?;
    let mut ids = Vec::new();
    for entry in entries {
        let type_ = entry.get("type").and_then(Value::as_str);
        let id_value = entry.get("value").and_then(Value::as_str);
        match (type_, id_value) {
            (Some(type_), Some(id_value)) => ids.push(RegistryId {
                type_: type_.to_string(),
                value: id_value.to_string(),
            }),
            _ => return Err(wrong_type("registry_ids")),
        }
    }
    Ok(ids)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const ISSUER: &str = "did:webvh:QmIssuer:trust.example.com";
    const SUBJECT: &str = "did:webvh:QmSubject:actor.example.com";

    fn header() -> Value {
        json!({
            "typ": IDENTITY_TRUST_STATEMENT_TYP,
            "profile_version": "swiss-profile-trust:1.0.0",
            "alg": "ES256",
            "kid": format!("{ISSUER}#assert-key-01"),
        })
    }

    fn payload() -> Value {
        json!({
            "sub": SUBJECT,
            "jti": "07f289d5-8b1f-4604-bf72-53bdcb71ee05",
            "iat": 1690360968u64,
            "nbf": 1690360968u64,
            "exp": 1753432968u64,
            "status": {
                "status_list": {
                    "idx": 0,
                    "uri": "https://status.example.com/statuslists/1.jwt"
                }
            },
            "entity_name": "John Smith's Smithery",
            "entity_name#de": "John Smith's Schmiderei",
            "entity_name#fr-CH": "La forge de John Smith",
            "is_state_actor": false,
            "registry_ids": [
                { "type": "UID", "value": "CHE-000.000.000" },
                { "type": "LEI", "value": "0A1B2C3D4E5F6G7H8J9I" }
            ]
        })
    }

    fn jwt(header: &Value, payload: &Value) -> String {
        let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(header).unwrap());
        let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap());
        let signature_b64 = URL_SAFE_NO_PAD.encode(b"signature-not-verified-here");
        format!("{header_b64}.{payload_b64}.{signature_b64}")
    }

    fn parse(
        header: &Value,
        payload: &Value,
    ) -> Result<IdentityTrustStatement, IdentityTrustStatementError> {
        jwt(header, payload).parse()
    }

    #[test]
    fn all_claims_are_parsed() {
        let statement = parse(&header(), &payload()).unwrap();

        assert_eq!(statement.issuer(), ISSUER);
        assert_eq!(statement.kid, format!("{ISSUER}#assert-key-01"));
        assert_eq!(statement.profile_version, "swiss-profile-trust:1.0.0");
        assert_eq!(statement.sub, SUBJECT);
        assert_eq!(statement.jti, "07f289d5-8b1f-4604-bf72-53bdcb71ee05");
        assert_eq!(statement.iat, 1690360968);
        assert_eq!(statement.nbf, Some(1690360968));
        assert_eq!(statement.exp, 1753432968);
        assert_eq!(statement.entity_name, "John Smith's Smithery");
        assert_eq!(
            statement.entity_name_localized,
            BTreeMap::from([
                ("de".to_string(), "John Smith's Schmiderei".to_string()),
                ("fr-CH".to_string(), "La forge de John Smith".to_string()),
            ])
        );
        assert!(!statement.is_state_actor);
        assert_eq!(
            statement.registry_ids,
            vec![
                RegistryId {
                    type_: "UID".into(),
                    value: "CHE-000.000.000".into()
                },
                RegistryId {
                    type_: "LEI".into(),
                    value: "0A1B2C3D4E5F6G7H8J9I".into()
                },
            ]
        );
        assert_eq!(statement.status.idx(), 0);
        assert_eq!(
            statement.status.uri(),
            "https://status.example.com/statuslists/1.jwt"
        );
        assert_eq!(statement.signature, b"signature-not-verified-here");
    }

    #[test]
    fn signing_input_is_the_received_header_and_payload() {
        let text = jwt(&header(), &payload());
        let statement: IdentityTrustStatement = text.parse().unwrap();
        let (signing_input, _) = text.rsplit_once('.').unwrap();
        assert_eq!(statement.signing_input, signing_input);
    }

    #[test]
    fn optional_claims_may_be_absent() {
        let mut payload = payload();
        let claims = payload.as_object_mut().unwrap();
        claims.remove("nbf");
        claims.remove("registry_ids");
        claims.remove("entity_name#de");
        claims.remove("entity_name#fr-CH");

        let statement = parse(&header(), &payload).unwrap();
        assert_eq!(statement.nbf, None);
        assert!(statement.registry_ids.is_empty());
        assert!(statement.entity_name_localized.is_empty());
    }

    #[test]
    fn every_required_claim_is_checked() {
        for claim in [
            "sub",
            "jti",
            "iat",
            "exp",
            "entity_name",
            "is_state_actor",
            "status",
        ] {
            let mut payload = payload();
            payload.as_object_mut().unwrap().remove(claim);
            match parse(&header(), &payload) {
                Err(IdentityTrustStatementError::MissingClaim(name)) => assert_eq!(name, claim),
                other => panic!("removing '{claim}': expected MissingClaim, got {other:?}"),
            }
        }
    }

    #[test]
    fn claims_with_the_wrong_type_are_rejected() {
        for (claim, value) in [
            ("is_state_actor", json!("false")),
            ("exp", json!("1753432968")),
            ("nbf", json!(-1)),
            ("entity_name#de", json!(42)),
            ("registry_ids", json!([{ "type": "UID" }])),
        ] {
            let mut payload = payload();
            payload[claim] = value;
            match parse(&header(), &payload) {
                Err(IdentityTrustStatementError::WrongClaimType(name)) => assert_eq!(name, claim),
                other => panic!("'{claim}': expected WrongClaimType, got {other:?}"),
            }
        }
    }

    #[test]
    fn trust_protocol_1_statement_is_rejected_by_its_typ() {
        let mut header = header();
        header["typ"] = json!("vc+sd-jwt");
        let error = parse(&header, &payload()).unwrap_err();
        assert!(matches!(
            error,
            IdentityTrustStatementError::UnexpectedTyp(_)
        ));
        assert!(error.to_string().contains("Trust Protocol 1.0"));
    }

    #[test]
    fn other_profile_versions_are_rejected() {
        let mut header = header();
        header["profile_version"] = json!("swiss-profile-trust:2.0.0");
        assert!(matches!(
            parse(&header, &payload()),
            Err(IdentityTrustStatementError::UnsupportedProfileVersion(_))
        ));
    }

    #[test]
    fn a_later_1_x_profile_version_is_accepted() {
        let mut header = header();
        header["profile_version"] = json!("swiss-profile-trust:1.1.0");
        assert!(parse(&header, &payload()).is_ok());
    }

    #[test]
    fn algorithms_other_than_es256_are_rejected() {
        let mut header = header();
        header["alg"] = json!("EdDSA");
        assert!(matches!(
            parse(&header, &payload()),
            Err(IdentityTrustStatementError::UnsupportedAlg(_))
        ));
    }

    #[test]
    fn kid_must_name_a_key() {
        let mut header = header();
        header["kid"] = json!(ISSUER);
        assert!(matches!(
            parse(&header, &payload()),
            Err(IdentityTrustStatementError::KidWithoutFragment(_))
        ));
    }

    #[test]
    fn missing_header_field_is_reported() {
        let mut header = header();
        header.as_object_mut().unwrap().remove("profile_version");
        assert!(matches!(
            parse(&header, &payload()),
            Err(IdentityTrustStatementError::MissingHeaderField(
                "profile_version"
            ))
        ));
    }

    #[test]
    fn malformed_jwt_is_rejected() {
        assert!(matches!(
            "only.two".parse::<IdentityTrustStatement>(),
            Err(IdentityTrustStatementError::JwtShape { got: 2 })
        ));
        assert!(matches!(
            "!!.e30.e30".parse::<IdentityTrustStatement>(),
            Err(IdentityTrustStatementError::Base64 {
                segment: "header",
                ..
            })
        ));
    }

    #[test]
    fn malformed_status_pointer_is_rejected() {
        let mut payload = payload();
        payload["status"]["status_list"] = json!({ "uri": "https://status.example.com/1.jwt" });
        assert!(matches!(
            parse(&header(), &payload),
            Err(IdentityTrustStatementError::StatusListPointer(_))
        ));
    }
}
