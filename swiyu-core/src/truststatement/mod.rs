//! SWIYU trust statements (Trust Protocol 2.0).
//!
//! Every statement of the Trust Protocol is a compact JWS whose header and
//! common claims are described by [`StatementEnvelope`]. The statement types
//! add their own claims on top:
//!
//! - [`IdentityTrustStatement`]: the trust statement issuer vouches for the
//!   real-world entity behind a DID.
//! - [`VerificationQueryPublicStatement`]: a verifier makes public what it asks
//!   holders for.
//! - [`ProtectedVerificationAuthorization`]: a verifier may request protected
//!   fields.
//! - [`ProtectedIssuanceAuthorization`]: an issuer may issue a protected
//!   credential type.
//!
//! [`TrustStatement`] is a statement of any of these types. All are about one
//! DID.
//!
//! Two further statements, a [`TrustList`] each, are about the ecosystem:
//!
//! - [`ProtectedIssuanceTrustList`]: the credential types that need an
//!   authorization to be issued.
//! - [`NonComplianceTrustList`]: the known bad actors.
//!
//! # Trusting a statement
//!
//! Parsing checks the form only. Call [`TrustStatement::verify`] or [`TrustList::verify`] before
//! you rely on the content. They return a [`VerifiedTrustStatement`] or a [`VerifiedTrustList`], so
//! that a function can demand a verified one by its parameter type.
//!
//! ```
//! # use std::error::Error;
//! #
//! use swiyu_core::didlog::VerifiedDIDLog;
//! use swiyu_core::statuslist::VerifiedStatusList;
//! use swiyu_core::truststatement::{TrustStatement, VerifiedTrustStatement};
//! use swiyu_core::{DID, DIDLog};
//!
//! # fn fetch(_url: &str) -> Result<String, Box<dyn Error>> {
//! #     Err("no network".into())
//! # }
//! // `trusted_issuer` comes from your configuration, not from the statement.
//! fn read_statement(
//!     jwt: &str,
//!     trusted_issuer: &DID,
//!     now: u64,
//! ) -> Result<VerifiedTrustStatement, Box<dyn Error>> {
//!     // `fetch` stands for your HTTP client.
//!     let log: DIDLog = fetch(&trusted_issuer.log_url())?.parse()?;
//!     let issuer: VerifiedDIDLog = log.verify(trusted_issuer)?;
//!
//!     let statement: TrustStatement = jwt.parse()?;
//!     let status_list = match statement.status() {
//!         Some(pointer) => {
//!             let url = pointer.uri();
//!             Some(VerifiedStatusList::from_jwt(&fetch(url)?, url, &issuer, now)?)
//!         }
//!         None => None,
//!     };
//!     Ok(statement.verify(&issuer, status_list.as_ref(), now)?)
//! }
//!
//! // Cannot be called with a statement that nobody verified.
//! fn entity_name(statement: &VerifiedTrustStatement) -> Option<&str> {
//!     match statement.statement() {
//!         TrustStatement::Identity(identity) => Some(&identity.entity_name().default),
//!         _ => None,
//!     }
//! }
//! #
//! # fn main() -> Result<(), Box<dyn Error>> {
//! # let jwt = include_str!(concat!(
//! #     env!("CARGO_MANIFEST_DIR"),
//! #     "/tests/fixtures/identity_trust_statement.jwt"
//! # ));
//! # let issuer = jwt.parse::<TrustStatement>()?.envelope().issuer().clone();
//! # assert!(read_statement(jwt, &issuer, 1_800_000_000).is_err());
//! #
//! // A statement can be read without verifying it, e.g. to show it, but not relied on.
//! let statement: TrustStatement = jwt.parse()?;
//! if let TrustStatement::Identity(identity) = &statement {
//!     assert_eq!(identity.entity_name().default, "Beta Credential Service");
//! }
//! #
//! #     Ok(())
//! # }
//! ```

mod identity;
mod issuance_authorization;
mod non_compliance_list;
mod protected_issuance_list;
mod verification_authorization;
mod verification_query;
mod verify;

pub use identity::{IDENTITY_TRUST_STATEMENT_TYP, IdentityTrustStatement, RegistryId};
pub use issuance_authorization::{
    ISSUANCE_REASON_MAX_CHARS, PROTECTED_ISSUANCE_AUTHORIZATION_TYP,
    ProtectedIssuanceAuthorization, VCT_NAME_MAX_CHARS,
};
pub use non_compliance_list::{
    NON_COMPLIANCE_TRUST_LIST_TYP, NonComplianceTrustList, NonCompliantActor,
};
pub use protected_issuance_list::{PROTECTED_ISSUANCE_TRUST_LIST_TYP, ProtectedIssuanceTrustList};
pub use verification_authorization::{
    PROTECTED_VERIFICATION_AUTHORIZATION_TYP, ProtectedVerificationAuthorization,
};
pub use verification_query::{
    ClaimPath, ClaimPathElement, ClaimQuery, CredentialQuery, CredentialQueryMeta, DcqlQuery,
    PURPOSE_DESCRIPTION_MAX_CHARS, PURPOSE_NAME_MAX_CHARS, VERIFICATION_QUERY_PUBLIC_STATEMENT_TYP,
    VerificationQueryPublicStatement, VerificationRequest,
};
pub use verify::{StatementVerifyError, VerifiedTrustList, VerifiedTrustStatement};

use std::collections::BTreeMap;
use std::str::FromStr;

use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::did::{DID, DIDError};
use crate::jws::{self, CompactJws, CompactJwsError};
use crate::key_id::{KeyIdError, VerificationMethodId};
use crate::statuslist::{StatusListError, StatusListPointer};

// The `typ` of a Trust Protocol 1.0 statement, which is no longer supported.
const TRUST_PROTOCOL_1_TYP: &str = "vc+sd-jwt";

// Accepted `profile_version` prefix: any 1.x of the Swiss Profile Trust.
const PROFILE_VERSION_PREFIX: &str = "swiss-profile-trust:1.";

/// The reason why a text is not a well-formed statement of the expected type.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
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
    UnexpectedTyp {
        /// The `typ` in the header.
        typ: String,
        /// The `typ` of the expected type.
        expected: &'static str,
    },
    /// The header `typ` is not the one of any supported statement type.
    #[error("typ '{0}' is not a supported statement type")]
    UnknownTyp(String),
    /// The header `profile_version` is not a Swiss Profile Trust 1.x.
    #[error("profile_version '{0}' is not supported (expected swiss-profile-trust:1.x)")]
    UnsupportedProfileVersion(String),
    /// The header `alg` is not ES256.
    #[error("alg '{0}' is not supported (expected {expected})", expected = jws::ALG_ES256)]
    UnsupportedAlg(String),
    /// The header `kid` is not `<issuer DID>#<key id>`.
    #[error("kid '{kid}' is invalid: {source}")]
    InvalidKid {
        /// The `kid`.
        kid: String,
        /// The underlying error.
        #[source]
        source: KeyIdError,
    },
    /// The `sub` claim is not a `did:webvh` DID.
    #[error("sub '{sub}' is invalid: {source}")]
    InvalidSubject {
        /// The `sub`.
        sub: String,
        /// The underlying error.
        #[source]
        source: DIDError,
    },
    /// The header field given as value is missing or not a string.
    #[error("missing '{0}' in header")]
    MissingHeaderField(&'static str),
    /// The claim given as value is missing.
    #[error("missing claim '{0}'")]
    MissingClaim(String),
    /// The claim given as value has the wrong JSON type.
    #[error("claim '{0}' has the wrong type")]
    WrongClaimType(String),
    /// `status.status_list` is malformed.
    #[error("status: {0}")]
    StatusListPointer(#[source] StatusListError),
    /// `request.type` is not `DCQL`.
    #[error("request type '{0}' is not supported (expected DCQL)")]
    UnsupportedRequestType(String),
    /// `request` is not a scope with a DCQL query.
    #[error("request: {0}")]
    Request(#[source] serde_json::Error),
}

/// A rule of the Trust Protocol that the content of a well-formed statement
/// breaks.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum StatementContentError {
    /// A text is longer than allowed.
    #[error("{claim} has {length} characters, more than the {max} allowed")]
    TextTooLong {
        /// The name of the claim.
        claim: &'static str,
        /// The length of the longest text in characters.
        length: usize,
        /// The maximum length in characters.
        max: usize,
    },
    /// A verification query does not ask for any credential.
    #[error("the query asks for no credential")]
    NoCredentialQuery,
    /// The credential query with the id given as value does not name a credential type.
    #[error("credential query '{0}' names no credential type (meta.vct_values)")]
    NoCredentialType(String),
    /// A protected verification authorization does not name a field.
    #[error("authorized_fields names no field")]
    NoAuthorizedField,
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

/// A statement of any supported type. Parsing takes the type from the header
/// `typ`.
///
/// See the [module][self] for an example and for what to check before relying on a statement.
#[derive(Debug, Clone)]
pub enum TrustStatement {
    /// Who is behind a DID.
    Identity(IdentityTrustStatement),
    /// What a verifier asks for.
    VerificationQuery(VerificationQueryPublicStatement),
    /// That a verifier may request protected fields.
    VerificationAuthorization(ProtectedVerificationAuthorization),
    /// That an issuer may issue a protected credential type.
    IssuanceAuthorization(ProtectedIssuanceAuthorization),
}

impl TrustStatement {
    /// What the statement has in common with all others: issuer, validity period and signature.
    pub fn envelope(&self) -> &StatementEnvelope {
        match self {
            Self::Identity(statement) => statement.envelope(),
            Self::VerificationQuery(statement) => statement.envelope(),
            Self::VerificationAuthorization(statement) => statement.envelope(),
            Self::IssuanceAuthorization(statement) => statement.envelope(),
        }
    }

    /// The DID the statement is about.
    pub fn subject(&self) -> &DID {
        match self {
            Self::Identity(statement) => statement.subject(),
            Self::VerificationQuery(statement) => statement.subject(),
            Self::VerificationAuthorization(statement) => statement.subject(),
            Self::IssuanceAuthorization(statement) => statement.subject(),
        }
    }

    /// Where to check whether the statement has been revoked; `None` for a type
    /// that cannot be revoked.
    pub fn status(&self) -> Option<&StatusListPointer> {
        match self {
            Self::Identity(statement) => Some(statement.status()),
            Self::VerificationQuery(_) => None,
            Self::VerificationAuthorization(statement) => Some(statement.status()),
            Self::IssuanceAuthorization(statement) => Some(statement.status()),
        }
    }

    /// The OpenID4VP `scope` of a verification query; `None` for other types.
    pub fn scope(&self) -> Option<&str> {
        match self {
            Self::VerificationQuery(statement) => Some(&statement.request().scope),
            Self::Identity(_)
            | Self::VerificationAuthorization(_)
            | Self::IssuanceAuthorization(_) => None,
        }
    }
}

/// # Errors
///
/// Returns a [`TrustStatementError`] if the text is not a well-formed statement of a supported
/// type.
impl FromStr for TrustStatement {
    type Err = TrustStatementError;

    fn from_str(jwt: &str) -> Result<Self, Self::Err> {
        let typ = header_string(&jws::decode_header(jwt)?, "typ")?;
        match typ.as_str() {
            IDENTITY_TRUST_STATEMENT_TYP => jwt.parse().map(Self::Identity),
            VERIFICATION_QUERY_PUBLIC_STATEMENT_TYP => jwt.parse().map(Self::VerificationQuery),
            PROTECTED_VERIFICATION_AUTHORIZATION_TYP => {
                jwt.parse().map(Self::VerificationAuthorization)
            }
            PROTECTED_ISSUANCE_AUTHORIZATION_TYP => jwt.parse().map(Self::IssuanceAuthorization),
            TRUST_PROTOCOL_1_TYP => Err(TrustStatementError::TrustProtocol1Statement),
            _ => Err(TrustStatementError::UnknownTyp(typ)),
        }
    }
}

/// One of the two statements about the whole ecosystem. Parsing takes the type
/// from the header `typ`.
///
/// ```
/// # use std::error::Error;
/// #
/// # fn main() -> Result<(), Box<dyn Error>> {
/// # let jwt = include_str!(concat!(
/// #     env!("CARGO_MANIFEST_DIR"),
/// #     "/tests/fixtures/non_compliance_trust_list.jwt"
/// # ));
/// use swiyu_core::DID;
/// use swiyu_core::truststatement::TrustList;
///
/// let list: TrustList = jwt.parse()?;
/// let did: DID = "did:webvh:QmeRNdoyWo1JGLpEMBBog8w6ge9DwhifotUfyP9vGG2mV9:example.com".parse()?;
/// if let TrustList::NonCompliance(list) = &list {
///     assert!(list.entry_of(&did).is_none());
/// }
/// #
/// #     Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub enum TrustList {
    /// The credential types that need an authorization to be issued.
    ProtectedIssuance(ProtectedIssuanceTrustList),
    /// The known bad actors.
    NonCompliance(NonComplianceTrustList),
}

impl TrustList {
    /// What the list has in common with all statements: issuer, validity period and signature.
    pub fn envelope(&self) -> &StatementEnvelope {
        match self {
            Self::ProtectedIssuance(list) => list.envelope(),
            Self::NonCompliance(list) => list.envelope(),
        }
    }

    /// Where to check whether the list has been revoked.
    pub fn status(&self) -> &StatusListPointer {
        match self {
            Self::ProtectedIssuance(list) => list.status(),
            Self::NonCompliance(list) => list.status(),
        }
    }
}

/// # Errors
///
/// Returns a [`TrustStatementError`] if the text is not a well-formed list of a supported type.
impl FromStr for TrustList {
    type Err = TrustStatementError;

    fn from_str(jwt: &str) -> Result<Self, Self::Err> {
        let typ = header_string(&jws::decode_header(jwt)?, "typ")?;
        match typ.as_str() {
            PROTECTED_ISSUANCE_TRUST_LIST_TYP => jwt.parse().map(Self::ProtectedIssuance),
            NON_COMPLIANCE_TRUST_LIST_TYP => jwt.parse().map(Self::NonCompliance),
            _ => Err(TrustStatementError::UnknownTyp(typ)),
        }
    }
}

/// What every statement of the Trust Protocol has: the header, the id, the
/// validity period, and the parts needed to verify the signature.
///
/// Parsing checks the form only. See [`TrustStatement::verify`] and
/// [`TrustList::verify`] for how to verify the whole statement.
#[derive(Debug, Clone)]
pub struct StatementEnvelope {
    kid: VerificationMethodId,
    profile_version: String,
    jti: String,
    validity: ValidityPeriod,
    signing_input: String,
    signature: Vec<u8>,
}

impl StatementEnvelope {
    /// Verification method that signed the statement:
    /// `<issuer DID>#<key id>`.
    pub fn kid(&self) -> &VerificationMethodId {
        &self.kid
    }

    /// The version of the Swiss Profile Trust, e.g. `swiss-profile-trust:1.0.0`.
    pub fn profile_version(&self) -> &str {
        &self.profile_version
    }

    /// Unique id of the statement.
    pub fn jti(&self) -> &str {
        &self.jti
    }

    /// When the statement is valid.
    pub fn validity(&self) -> ValidityPeriod {
        self.validity
    }

    /// `<header>.<payload>` exactly as received: the bytes the issuer signed.
    pub fn signing_input(&self) -> &str {
        &self.signing_input
    }

    /// The raw signature: for ES256 the 64-byte `r || s` form.
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }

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

/// The reason why a statement or a status list is not valid at a given time.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ValidityError {
    /// It becomes valid at the Unix time given as value.
    #[error("not valid before Unix time {0}")]
    NotYetValid(u64),
    /// It expired at the Unix time given as value.
    #[error("expired at Unix time {0}")]
    Expired(u64),
}

pub(crate) fn check_validity(
    not_before: Option<u64>,
    expires: u64,
    now: u64,
) -> Result<(), ValidityError> {
    if let Some(not_before) = not_before
        && now < not_before
    {
        return Err(ValidityError::NotYetValid(not_before));
    }
    if now >= expires {
        return Err(ValidityError::Expired(expires));
    }
    Ok(())
}

/// A text with a default value and translations keyed by BCP 47 language tag.
/// In a statement, the default is the claim `<name>` and a translation the
/// claim `<name>#<language tag>`. The APIs of the trust registry use a map
/// instead: `{"default": "<text>", "<language tag>": "<text>"}`.
///
/// ```
/// # use std::error::Error;
/// #
/// # fn main() -> Result<(), Box<dyn Error>> {
/// use serde_json::json;
/// use swiyu_core::truststatement::LocalizedText;
///
/// let name: LocalizedText = serde_json::from_value(json!({
///     "default": "Age check",
///     "de-CH": "Alterskontrolle",
/// }))?;
/// assert_eq!(name.default, "Age check");
/// assert_eq!(name.localized["de-CH"], "Alterskontrolle");
/// #
/// #     Ok(())
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "BTreeMap<String, String>")]
pub struct LocalizedText {
    /// The text for all languages without a translation.
    pub default: String,
    /// The translations by language tag.
    pub localized: BTreeMap<String, String>,
}

const DEFAULT_TEXT_KEY: &str = "default";

/// The reason why a map is not a valid [`LocalizedText`].
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum LocalizedTextError {
    /// There is no `default` text.
    #[error("there is no 'default' text")]
    MissingDefault,
    /// The text with the key given as value is empty.
    #[error("the '{0}' text is empty")]
    EmptyText(String),
    /// The tag cannot become part of a claim name.
    #[error("'{0}' is not a language tag")]
    InvalidLanguageTag(String),
}

/// Reads the map form.
///
/// # Errors
///
/// Returns a [`LocalizedTextError`] if there is no `default`, a text is empty, or a key cannot be a
/// language tag.
impl TryFrom<BTreeMap<String, String>> for LocalizedText {
    type Error = LocalizedTextError;

    fn try_from(mut texts: BTreeMap<String, String>) -> Result<Self, Self::Error> {
        for (language_tag, text) in &texts {
            if language_tag.is_empty()
                || language_tag.contains(|c: char| c == '#' || c.is_whitespace())
            {
                return Err(LocalizedTextError::InvalidLanguageTag(language_tag.clone()));
            }
            if text.trim().is_empty() {
                return Err(LocalizedTextError::EmptyText(language_tag.clone()));
            }
        }
        let default = texts
            .remove(DEFAULT_TEXT_KEY)
            .ok_or(LocalizedTextError::MissingDefault)?;
        Ok(Self {
            default,
            localized: texts,
        })
    }
}

/// Writes the map form.
impl From<&LocalizedText> for Value {
    fn from(text: &LocalizedText) -> Self {
        let mut texts = json!(text.localized);
        texts[DEFAULT_TEXT_KEY] = json!(text.default);
        texts
    }
}

impl LocalizedText {
    /// The length in characters of the longest text, default or translation.
    pub fn longest_text_chars(&self) -> usize {
        let mut longest = self.default.chars().count();
        for text in self.localized.values() {
            longest = longest.max(text.chars().count());
        }
        longest
    }

    // Counts characters, not bytes, of every text.
    fn check_length(&self, claim: &'static str, max: usize) -> Result<(), StatementContentError> {
        let length = self.longest_text_chars();
        if length > max {
            return Err(StatementContentError::TextTooLong { claim, length, max });
        }
        Ok(())
    }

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

fn required_array<'a>(
    payload: &'a Map<String, Value>,
    name: &str,
) -> Result<&'a Vec<Value>, TrustStatementError> {
    let value = required_claim(payload, name)?;
    value.as_array().ok_or_else(|| wrong_type(name))
}

fn required_strings(
    payload: &Map<String, Value>,
    name: &str,
) -> Result<Vec<String>, TrustStatementError> {
    let mut strings = Vec::new();
    for entry in required_array(payload, name)? {
        let string = entry.as_str().ok_or_else(|| wrong_type(name))?;
        strings.push(string.to_string());
    }
    Ok(strings)
}

fn subject(payload: &Map<String, Value>) -> Result<DID, TrustStatementError> {
    let sub = required_string(payload, "sub")?;
    DID::from_str(&sub).map_err(|source| TrustStatementError::InvalidSubject { sub, source })
}

fn status_list_pointer(
    payload: &Map<String, Value>,
) -> Result<StatusListPointer, TrustStatementError> {
    let pointer = required_claim(payload, "status")?
        .get("status_list")
        .ok_or_else(|| TrustStatementError::MissingClaim("status.status_list".into()))?;
    Ok(StatusListPointer::try_from(pointer)?)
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

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

    // The integration tests cover the dispatch to the supported types with real statements.
    #[test]
    fn unsupported_statement_types_are_rejected() {
        let parse = |typ: &str| {
            let header = URL_SAFE_NO_PAD.encode(format!(r#"{{"typ":"{typ}","alg":"ES256"}}"#));
            format!("{header}.e30.c2ln").parse::<TrustStatement>()
        };
        assert!(matches!(
            parse("oauth-authz-req+jwt"),
            Err(TrustStatementError::UnknownTyp(typ)) if typ == "oauth-authz-req+jwt"
        ));
        assert!(matches!(
            parse("vc+sd-jwt"),
            Err(TrustStatementError::TrustProtocol1Statement)
        ));
    }

    fn localized_text(map: Value) -> Result<LocalizedText, serde_json::Error> {
        serde_json::from_value(map)
    }

    #[test]
    fn the_map_form_of_a_localized_text_round_trips() {
        let map = json!({ "default": "Age check", "de-CH": "Alterskontrolle", "en": "Age check" });

        let text = localized_text(map.clone()).unwrap();

        assert_eq!(text.default, "Age check");
        assert_eq!(text.localized["de-CH"], "Alterskontrolle");
        assert_eq!(Value::from(&text), map);
    }

    #[test]
    fn malformed_maps_are_not_a_localized_text() {
        for (map, expected) in [
            (json!({ "de": "Text" }), "no 'default' text"),
            (json!({ "default": " " }), "'default' text is empty"),
            (json!({ "default": "Text", "de": "" }), "'de' text is empty"),
            (
                json!({ "default": "Text", "de#CH": "Text" }),
                "'de#CH' is not a language tag",
            ),
            (
                json!({ "default": "Text", "de CH": "Text" }),
                "'de CH' is not a language tag",
            ),
            (
                json!({ "default": "Text", "": "Text" }),
                "'' is not a language tag",
            ),
            (json!({ "default": 1 }), "expected a string"),
        ] {
            let error = localized_text(map).unwrap_err().to_string();
            assert!(error.contains(expected), "{error}");
        }
    }
}
