//! SWIYU trust statements (Trust Protocol 2.0).
//!
//! Every statement of the Trust Protocol is a compact JWS whose header and
//! common claims are described by [`StatementEnvelope`]. The statement types
//! add their own claims on top:
//!
//! - [`IdentityTrustStatement`]: the trust statement issuer vouches for the
//!   real-world entity behind a DID.
//!
//! Pure: no I/O, no async, no signature verification. Fetching from the trust
//! registry and verifying signatures live in the consuming application.

mod identity;

pub use identity::{IDENTITY_TRUST_STATEMENT_TYP, IdentityTrustStatement, RegistryId};

use std::collections::BTreeMap;
use std::str::FromStr;

use serde_json::{Map, Value};

use crate::did::{DID, DIDError};
use crate::jws::{self, CompactJws, CompactJwsError};
use crate::key_id::{KeyIdError, VerificationMethodId};
use crate::statuslist::StatusListError;

// The `typ` of a Trust Protocol 1.0 statement, which is no longer supported.
const TRUST_PROTOCOL_1_TYP: &str = "vc+sd-jwt";

// Accepted `profile_version` prefix: any 1.x of the Swiss Profile Trust.
const PROFILE_VERSION_PREFIX: &str = "swiss-profile-trust:1.";

#[derive(Debug, thiserror::Error)]
pub enum TrustStatementError {
    /// The text is not a well-formed compact JWS.
    #[error("{0}")]
    Jws(#[source] CompactJwsError),
    /// The header `typ` is the one of a Trust Protocol 1.0 statement.
    #[error(
        "typ '{TRUST_PROTOCOL_1_TYP}' is a Trust Protocol 1.0 statement, which is no longer supported"
    )]
    TrustProtocol1Statement,
    /// The header `typ` is not the one of the expected statement type.
    #[error("typ '{typ}' is not '{expected}'")]
    UnexpectedTyp { typ: String, expected: &'static str },
    /// The header `profile_version` is not a Swiss Profile Trust 1.x.
    #[error("profile_version '{0}' is not supported (expected swiss-profile-trust:1.x)")]
    UnsupportedProfileVersion(String),
    /// The header `alg` is not ES256.
    #[error("alg '{0}' is not supported (expected {expected})", expected = jws::ALG_ES256)]
    UnsupportedAlg(String),
    /// The header `kid` is not `<issuer DID>#<key id>`.
    #[error("kid '{kid}' is invalid: {source}")]
    InvalidKid {
        kid: String,
        #[source]
        source: KeyIdError,
    },
    /// The `sub` claim is not a `did:webvh` DID.
    #[error("sub '{sub}' is invalid: {source}")]
    InvalidSubject {
        sub: String,
        #[source]
        source: DIDError,
    },
    #[error("missing '{0}' in header")]
    MissingHeaderField(&'static str),
    #[error("missing claim '{0}'")]
    MissingClaim(String),
    #[error("claim '{0}' has the wrong type")]
    WrongClaimType(String),
    /// `status.status_list` is malformed.
    #[error("status: {0}")]
    StatusListPointer(#[source] StatusListError),
}

impl From<CompactJwsError> for TrustStatementError {
    fn from(error: CompactJwsError) -> Self {
        Self::Jws(error)
    }
}

impl From<StatusListError> for TrustStatementError {
    fn from(error: StatusListError) -> Self {
        Self::StatusListPointer(error)
    }
}

/// What every statement of the Trust Protocol has: the header, the id, the
/// validity period, and the parts needed to verify the signature.
///
/// Parsing checks the form only. The signature, the issuer and the validity
/// period are the caller's to check; `signing_input` and `signature` carry
/// what the signature check needs.
#[derive(Debug, Clone)]
pub struct StatementEnvelope {
    /// Verification method that signed the statement:
    /// `<issuer DID>#<key id>`.
    pub kid: VerificationMethodId,
    pub profile_version: String,
    /// Unique id of the statement.
    pub jti: String,
    pub validity: ValidityPeriod,
    /// `<header>.<payload>` exactly as received: the bytes the issuer signed.
    pub signing_input: String,
    /// The raw signature: for ES256 the 64-byte `r || s` form.
    pub signature: Vec<u8>,
}

impl StatementEnvelope {
    /// The DID of the issuer: the `kid` without its `#fragment`. A statement
    /// has no `iss` claim.
    pub fn issuer(&self) -> &DID {
        &self.kid.did
    }

    // Returns the envelope and the payload, from which the statement type reads its own claims.
    fn parse(
        jwt: &str,
        expected_typ: &'static str,
    ) -> Result<(Self, Map<String, Value>), TrustStatementError> {
        // The header is checked first, so a Trust Protocol 1.0 statement
        // fails on its typ rather than on its SD-JWT disclosures.
        let header = check_header(&jws::decode_header(jwt)?, expected_typ)?;

        let CompactJws {
            payload,
            signing_input,
            signature,
            ..
        } = CompactJws::from_str(jwt)?;

        let envelope = Self {
            kid: header.kid,
            profile_version: header.profile_version,
            jti: required_string(&payload, "jti")?,
            validity: ValidityPeriod {
                iat: required_u64(&payload, "iat")?,
                nbf: optional_u64(&payload, "nbf")?,
                exp: required_u64(&payload, "exp")?,
            },
            signing_input,
            signature,
        };
        Ok((envelope, payload))
    }
}

/// The validity period of a statement, Unix seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidityPeriod {
    /// Issued at.
    pub iat: u64,
    /// Not valid before.
    pub nbf: Option<u64>,
    /// Expiry.
    pub exp: u64,
}

/// A text with a default value and translations keyed by BCP 47 language tag.
/// In a statement, the default is the claim `<name>` and a translation the
/// claim `<name>#<language tag>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalizedText {
    pub default: String,
    pub localized: BTreeMap<String, String>,
}

impl LocalizedText {
    fn from_claims(payload: &Map<String, Value>, name: &str) -> Result<Self, TrustStatementError> {
        let default = required_string(payload, name)?;
        let prefix = format!("{name}#");
        let mut localized = BTreeMap::new();
        for (claim, value) in payload {
            let Some(language_tag) = claim.strip_prefix(&prefix) else {
                continue;
            };
            let text = value.as_str().ok_or_else(|| wrong_type(claim))?;
            localized.insert(language_tag.to_string(), text.to_string());
        }
        Ok(Self { default, localized })
    }
}

struct HeaderFields {
    kid: VerificationMethodId,
    profile_version: String,
}

fn check_header(
    header: &Map<String, Value>,
    expected_typ: &'static str,
) -> Result<HeaderFields, TrustStatementError> {
    let typ = header_string(header, "typ")?;
    if typ == TRUST_PROTOCOL_1_TYP {
        return Err(TrustStatementError::TrustProtocol1Statement);
    }
    if typ != expected_typ {
        return Err(TrustStatementError::UnexpectedTyp {
            typ,
            expected: expected_typ,
        });
    }
    let profile_version = header_string(header, "profile_version")?;
    if !profile_version.starts_with(PROFILE_VERSION_PREFIX) {
        return Err(TrustStatementError::UnsupportedProfileVersion(
            profile_version,
        ));
    }
    let alg = header_string(header, "alg")?;
    if alg != jws::ALG_ES256 {
        return Err(TrustStatementError::UnsupportedAlg(alg));
    }
    let kid = header_string(header, "kid")?;
    let kid = VerificationMethodId::from_str(&kid)
        .map_err(|source| TrustStatementError::InvalidKid { kid, source })?;
    Ok(HeaderFields {
        kid,
        profile_version,
    })
}

fn header_string(
    header: &Map<String, Value>,
    name: &'static str,
) -> Result<String, TrustStatementError> {
    header
        .get(name)
        .and_then(Value::as_str)
        .map(String::from)
        .ok_or(TrustStatementError::MissingHeaderField(name))
}

fn required_claim<'a>(
    payload: &'a Map<String, Value>,
    name: &str,
) -> Result<&'a Value, TrustStatementError> {
    payload
        .get(name)
        .ok_or_else(|| TrustStatementError::MissingClaim(name.to_string()))
}

fn wrong_type(name: &str) -> TrustStatementError {
    TrustStatementError::WrongClaimType(name.to_string())
}

fn required_string(
    payload: &Map<String, Value>,
    name: &str,
) -> Result<String, TrustStatementError> {
    let value = required_claim(payload, name)?;
    value
        .as_str()
        .map(String::from)
        .ok_or_else(|| wrong_type(name))
}

fn subject(payload: &Map<String, Value>) -> Result<DID, TrustStatementError> {
    let sub = required_string(payload, "sub")?;
    DID::from_str(&sub).map_err(|source| TrustStatementError::InvalidSubject { sub, source })
}

fn required_u64(payload: &Map<String, Value>, name: &str) -> Result<u64, TrustStatementError> {
    let value = required_claim(payload, name)?;
    value.as_u64().ok_or_else(|| wrong_type(name))
}

fn optional_u64(
    payload: &Map<String, Value>,
    name: &str,
) -> Result<Option<u64>, TrustStatementError> {
    match payload.get(name) {
        None => Ok(None),
        Some(value) => value.as_u64().map(Some).ok_or_else(|| wrong_type(name)),
    }
}

fn required_bool(payload: &Map<String, Value>, name: &str) -> Result<bool, TrustStatementError> {
    let value = required_claim(payload, name)?;
    value.as_bool().ok_or_else(|| wrong_type(name))
}
