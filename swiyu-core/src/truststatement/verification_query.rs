use std::fmt;
use std::str::FromStr;

use serde::Deserialize;
use serde_json::Value;

use crate::did::DID;

use super::{LocalizedText, StatementEnvelope, TrustStatementError, required_claim, subject};

/// JWT header `typ` of a verification query public statement.
pub const VERIFICATION_QUERY_PUBLIC_STATEMENT_TYP: &str =
    "swiyu-verification-query-public-statement+jwt";

/// Maximum length of a purpose name, default or translation, in characters.
pub const PURPOSE_NAME_MAX_CHARS: usize = 40;
/// Maximum length of a purpose description, default or translation, in
/// characters.
pub const PURPOSE_DESCRIPTION_MAX_CHARS: usize = 1000;

// The only request type the Trust Protocol 2.0 defines.
const REQUEST_TYPE_DCQL: &str = "DCQL";

/// A verification query public statement, vqPS (Trust Protocol 2.0): the
/// verifier in `sub` makes public what it asks holders for, and why. The
/// public transparency statement issuer signs it.
///
/// It has no status list: it cannot be revoked, only expire.
///
/// Parsing checks the statement's form only. The signature, the issuer and the
/// validity period are the caller's to check, and so are the content rules, see
/// [`check_content`][Self::check_content].
#[derive(Debug, Clone)]
pub struct VerificationQueryPublicStatement {
    pub envelope: StatementEnvelope,
    /// The DID of the verifier.
    pub sub: DID,
    pub purpose_name: LocalizedText,
    pub purpose_description: LocalizedText,
    pub request: VerificationRequest,
}

/// The presentation request a verification query public statement is about.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct VerificationRequest {
    /// The OpenID4VP `scope` by which presentation requests refer to the query.
    pub scope: String,
    pub query: DcqlQuery,
}

/// A DCQL query: the parts that say what is asked for, and the query as
/// received.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "Value")]
pub struct DcqlQuery {
    pub credentials: Vec<CredentialQuery>,
    /// The complete query, with the members that are not modelled, such as
    /// `credential_sets`.
    pub raw: Value,
}

impl TryFrom<Value> for DcqlQuery {
    type Error = serde_json::Error;

    fn try_from(raw: Value) -> Result<Self, Self::Error> {
        #[derive(Deserialize)]
        struct ModelledMembers {
            credentials: Vec<CredentialQuery>,
        }

        let ModelledMembers { credentials } = ModelledMembers::deserialize(&raw)?;
        Ok(Self { credentials, raw })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CredentialQuery {
    pub id: String,
    pub format: String,
    #[serde(default)]
    pub meta: CredentialQueryMeta,
    /// The requested claims. Empty if the query names none.
    #[serde(default)]
    pub claims: Vec<ClaimQuery>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct CredentialQueryMeta {
    /// The accepted credential types.
    #[serde(default)]
    pub vct_values: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ClaimQuery {
    pub path: ClaimPath,
}

/// The path to a claim in a credential. Displayed as `address.street`, with
/// `[]` for all elements of an array and `[0]` for a single one.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ClaimPath(pub Vec<ClaimPathElement>);

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum ClaimPathElement {
    Name(String),
    Index(u64),
    /// `null` in the query.
    AllElements,
}

impl fmt::Display for ClaimPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (position, element) in self.0.iter().enumerate() {
            match element {
                ClaimPathElement::Name(name) if position == 0 => write!(f, "{name}")?,
                ClaimPathElement::Name(name) => write!(f, ".{name}")?,
                ClaimPathElement::Index(index) => write!(f, "[{index}]")?,
                ClaimPathElement::AllElements => write!(f, "[]")?,
            }
        }
        Ok(())
    }
}

/// A rule of the Trust Protocol that the content of a verification query public
/// statement breaks.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum VerificationQueryContentError {
    #[error("{claim} has {length} characters, more than the {max} allowed")]
    TextTooLong {
        claim: &'static str,
        length: usize,
        max: usize,
    },
    #[error("the query asks for no credential")]
    NoCredentialQuery,
    #[error("credential query '{0}' names no credential type (meta.vct_values)")]
    NoCredentialType(String),
}

/// Checks the rules of the Trust Protocol for the content of a verification
/// query public statement, published or yet to be submitted: the length of the
/// texts, and that every credential query names a credential type.
pub fn check_verification_query_content(
    purpose_name: &LocalizedText,
    purpose_description: &LocalizedText,
    query: &DcqlQuery,
) -> Result<(), VerificationQueryContentError> {
    for (claim, text, max) in [
        ("purpose_name", purpose_name, PURPOSE_NAME_MAX_CHARS),
        (
            "purpose_description",
            purpose_description,
            PURPOSE_DESCRIPTION_MAX_CHARS,
        ),
    ] {
        let length = text.longest_text_chars();
        if length > max {
            return Err(VerificationQueryContentError::TextTooLong { claim, length, max });
        }
    }
    if query.credentials.is_empty() {
        return Err(VerificationQueryContentError::NoCredentialQuery);
    }
    for credential in &query.credentials {
        if credential.meta.vct_values.is_empty() {
            return Err(VerificationQueryContentError::NoCredentialType(
                credential.id.clone(),
            ));
        }
    }
    Ok(())
}

impl VerificationQueryPublicStatement {
    /// See [`check_verification_query_content`]. Not part of parsing, so that a
    /// statement breaking the rules can still be shown.
    pub fn check_content(&self) -> Result<(), VerificationQueryContentError> {
        check_verification_query_content(
            &self.purpose_name,
            &self.purpose_description,
            &self.request.query,
        )
    }
}

impl FromStr for VerificationQueryPublicStatement {
    type Err = TrustStatementError;

    fn from_str(jwt: &str) -> Result<Self, Self::Err> {
        let (envelope, payload) =
            StatementEnvelope::parse(jwt, VERIFICATION_QUERY_PUBLIC_STATEMENT_TYP)?;

        let request = required_claim(&payload, "request")?;
        let request_type = request
            .get("type")
            .and_then(Value::as_str)
            .ok_or_else(|| TrustStatementError::MissingClaim("request.type".into()))?;
        if request_type != REQUEST_TYPE_DCQL {
            return Err(TrustStatementError::UnsupportedRequestType(
                request_type.to_string(),
            ));
        }

        Ok(Self {
            sub: subject(&payload)?,
            purpose_name: LocalizedText::from_claims(&payload, "purpose_name")?,
            purpose_description: LocalizedText::from_claims(&payload, "purpose_description")?,
            request: VerificationRequest::deserialize(request)
                .map_err(TrustStatementError::Request)?,
            envelope,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use serde_json::json;

    fn payload() -> Value {
        json!({
            "sub": "did:webvh:QmVerifier:verifier.example.com",
            "jti": "07f289d5-8b1f-4604-bf72-53bdcb71ee05",
            "iat": 1690360968u64,
            "exp": 1753432968u64,
            "purpose_name": "Age check",
            "purpose_name#de-CH": "Alterskontrolle",
            "purpose_description": "We check that you are over 18.",
            "request": {
                "type": "DCQL",
                "scope": "com.example.age_check",
                "query": {
                    "credentials": [{
                        "id": "eid",
                        "format": "dc+sd-jwt",
                        "meta": { "vct_values": ["urn:vct:example"] },
                        "claims": [{ "path": ["age_over_18"], "values": [true] }]
                    }],
                    "credential_sets": [{ "options": [["eid"]] }]
                }
            }
        })
    }

    fn parse(payload: &Value) -> Result<VerificationQueryPublicStatement, TrustStatementError> {
        let header = json!({
            "typ": VERIFICATION_QUERY_PUBLIC_STATEMENT_TYP,
            "profile_version": "swiss-profile-trust:1.0.0",
            "alg": "ES256",
            "kid": "did:webvh:QmIssuer:transparency.example.com#assert-key-01",
        });
        let encode = |value: &Value| URL_SAFE_NO_PAD.encode(value.to_string());
        format!("{}.{}.c2ln", encode(&header), encode(payload)).parse()
    }

    #[test]
    fn purpose_and_request_are_parsed() {
        let statement = parse(&payload()).unwrap();

        assert_eq!(statement.purpose_name.default, "Age check");
        assert_eq!(statement.purpose_name.localized["de-CH"], "Alterskontrolle");
        assert_eq!(
            statement.purpose_description.default,
            "We check that you are over 18."
        );
        assert_eq!(statement.request.scope, "com.example.age_check");
        let credential = &statement.request.query.credentials[0];
        assert_eq!(credential.id, "eid");
        assert_eq!(credential.format, "dc+sd-jwt");
        assert_eq!(credential.meta.vct_values, ["urn:vct:example"]);
        assert_eq!(credential.claims[0].path.to_string(), "age_over_18");
        // With the members that are not modelled.
        assert_eq!(statement.request.query.raw, payload()["request"]["query"]);
        assert_eq!(statement.check_content(), Ok(()));
    }

    #[test]
    fn a_credential_query_may_name_no_claims() {
        let mut payload = payload();
        let credential = &mut payload["request"]["query"]["credentials"][0];
        credential.as_object_mut().unwrap().remove("claims");

        let statement = parse(&payload).unwrap();

        assert!(statement.request.query.credentials[0].claims.is_empty());
        assert_eq!(statement.check_content(), Ok(()));
    }

    #[test]
    fn claim_paths_show_array_elements() {
        for (path, expected) in [
            (json!(["address", "street"]), "address.street"),
            (json!(["degrees", null, "type"]), "degrees[].type"),
            (json!(["nationalities", 0]), "nationalities[0]"),
        ] {
            let path = ClaimPath::deserialize(path).unwrap();
            assert_eq!(path.to_string(), expected);
        }
    }

    #[test]
    fn required_claims_are_checked() {
        for claim in ["sub", "purpose_name", "purpose_description", "request"] {
            let mut payload = payload();
            payload.as_object_mut().unwrap().remove(claim);
            match parse(&payload) {
                Err(TrustStatementError::MissingClaim(name)) => assert_eq!(name, claim),
                other => panic!("removing '{claim}': expected MissingClaim, got {other:?}"),
            }
        }
    }

    #[test]
    fn malformed_requests_are_rejected() {
        for member in ["scope", "query"] {
            let mut payload = payload();
            payload["request"].as_object_mut().unwrap().remove(member);
            let error = parse(&payload).unwrap_err();
            assert!(matches!(error, TrustStatementError::Request(_)), "{error}");
            assert!(error.to_string().contains(member), "{error}");
        }
    }

    #[test]
    fn request_types_other_than_dcql_are_rejected() {
        let mut payload = payload();
        payload["request"]["type"] = json!("PEX");
        assert!(matches!(
            parse(&payload),
            Err(TrustStatementError::UnsupportedRequestType(_))
        ));
    }

    #[test]
    fn text_limits_count_characters_of_every_translation() {
        let mut payload = payload();
        // 40 characters, 80 bytes.
        payload["purpose_name#de-CH"] = json!("ä".repeat(40));
        assert_eq!(parse(&payload).unwrap().check_content(), Ok(()));

        payload["purpose_name#de-CH"] = json!("ä".repeat(41));
        assert_eq!(
            parse(&payload).unwrap().check_content(),
            Err(VerificationQueryContentError::TextTooLong {
                claim: "purpose_name",
                length: 41,
                max: 40,
            })
        );
    }

    #[test]
    fn a_query_must_name_the_credentials_it_asks_for() {
        let mut without_type = payload();
        without_type["request"]["query"]["credentials"][0]["meta"] = json!({});
        assert_eq!(
            parse(&without_type).unwrap().check_content(),
            Err(VerificationQueryContentError::NoCredentialType(
                "eid".into()
            ))
        );

        let mut without_credentials = payload();
        without_credentials["request"]["query"]["credentials"] = json!([]);
        assert_eq!(
            parse(&without_credentials).unwrap().check_content(),
            Err(VerificationQueryContentError::NoCredentialQuery)
        );
    }
}
