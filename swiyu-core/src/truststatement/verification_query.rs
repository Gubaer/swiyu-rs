use std::fmt;
use std::str::FromStr;

use serde::Deserialize;
use serde_json::Value;

use crate::did::DID;

use super::{
    LocalizedText, StatementContentError, StatementEnvelope, TrustStatementError, required_claim,
    subject,
};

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
/// Parsing does not verify the statement, see [`from_str`][Self::from_str].
#[derive(Debug, Clone)]
pub struct VerificationQueryPublicStatement {
    envelope: StatementEnvelope,
    sub: DID,
    purpose_name: LocalizedText,
    purpose_description: LocalizedText,
    request: VerificationRequest,
}

/// The presentation request a verification query public statement is about.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[non_exhaustive]
pub struct VerificationRequest {
    /// The OpenID4VP `scope` by which presentation requests refer to the query.
    pub scope: String,
    /// The credentials and claims asked for.
    pub query: DcqlQuery,
}

/// A DCQL query: the parts that say what is asked for, and the query as
/// received.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "Value")]
#[non_exhaustive]
pub struct DcqlQuery {
    /// The queries for single credentials.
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

/// The query for one credential in a [`DcqlQuery`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[non_exhaustive]
pub struct CredentialQuery {
    /// The name of this query within the DCQL query.
    pub id: String,
    /// The format of the credential, e.g. `dc+sd-jwt`.
    pub format: String,
    /// What the credential must be.
    #[serde(default)]
    pub meta: CredentialQueryMeta,
    /// The requested claims. Empty if the query names none.
    #[serde(default)]
    pub claims: Vec<ClaimQuery>,
}

/// The `meta` object of a [`CredentialQuery`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[non_exhaustive]
pub struct CredentialQueryMeta {
    /// The accepted credential types.
    #[serde(default)]
    pub vct_values: Vec<String>,
}

/// The query for one claim in a [`CredentialQuery`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[non_exhaustive]
pub struct ClaimQuery {
    /// Where the claim is in the credential.
    pub path: ClaimPath,
}

/// The path to a claim in a credential. Displayed as `address.street`, with
/// `[]` for all elements of an array and `[0]` for a single one.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ClaimPath(pub Vec<ClaimPathElement>);

/// One step of a [`ClaimPath`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum ClaimPathElement {
    /// The member of an object with this name.
    Name(String),
    /// The element of an array at this index, starting at 0.
    Index(u64),
    /// All elements of an array. Written as `null` in the query.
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

impl VerificationQueryPublicStatement {
    /// The parts all statements have: issuer, validity period and signature.
    pub fn envelope(&self) -> &StatementEnvelope {
        &self.envelope
    }

    /// The DID of the verifier.
    pub fn subject(&self) -> &DID {
        &self.sub
    }

    /// The short name of the purpose the verifier asks for.
    pub fn purpose_name(&self) -> &LocalizedText {
        &self.purpose_name
    }

    /// Why the verifier asks.
    pub fn purpose_description(&self) -> &LocalizedText {
        &self.purpose_description
    }

    /// What the verifier asks for.
    pub fn request(&self) -> &VerificationRequest {
        &self.request
    }

    /// Checks only the rules of the Trust Protocol for the content: the length of the purpose
    /// texts, that the query asks for a credential, and that every credential query names a
    /// credential type.
    ///
    /// Does not verify the signature, the issuer or the validity period. A statement that passes is
    /// not yet one to trust, see [`TrustStatement::verify`][super::TrustStatement::verify].
    ///
    /// Not part of parsing, so that a statement breaking a rule can still be shown.
    ///
    /// # Errors
    ///
    /// Returns a [`StatementContentError`] if the content breaks a rule.
    pub fn check_content_rules(&self) -> Result<(), StatementContentError> {
        Self::check_draft(
            &self.purpose_name,
            &self.purpose_description,
            &self.request.query,
        )
    }

    /// Checks the rules of the Trust Protocol for the content of a statement that is yet to be
    /// submitted: the length of the texts, and that every credential query names a credential
    /// type.
    ///
    /// ```
    /// # use std::error::Error;
    /// #
    /// # fn main() -> Result<(), Box<dyn Error>> {
    /// use std::collections::BTreeMap;
    ///
    /// use serde_json::json;
    /// use swiyu_core::truststatement::{
    ///     DcqlQuery, LocalizedText, VerificationQueryPublicStatement,
    /// };
    ///
    /// let purpose_name = LocalizedText {
    ///     default: "Age check".into(),
    ///     localized: BTreeMap::new(),
    /// };
    /// let purpose_description = LocalizedText {
    ///     default: "We check that you are at least 18 years old.".into(),
    ///     localized: BTreeMap::new(),
    /// };
    /// let query = DcqlQuery::try_from(json!({
    ///     "credentials": [{
    ///         "id": "id-card",
    ///         "format": "dc+sd-jwt",
    ///         "meta": { "vct_values": ["urn:example:id-card"] },
    ///         "claims": [{ "path": ["age_over_18"] }],
    ///     }],
    /// }))?;
    /// VerificationQueryPublicStatement::check_draft(&purpose_name, &purpose_description, &query)?;
    /// #
    /// #     Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`StatementContentError::TextTooLong`], [`StatementContentError::NoCredentialQuery`]
    /// or [`StatementContentError::NoCredentialType`].
    pub fn check_draft(
        purpose_name: &LocalizedText,
        purpose_description: &LocalizedText,
        query: &DcqlQuery,
    ) -> Result<(), StatementContentError> {
        purpose_name.check_length("purpose_name", PURPOSE_NAME_MAX_CHARS)?;
        purpose_description.check_length("purpose_description", PURPOSE_DESCRIPTION_MAX_CHARS)?;
        if query.credentials.is_empty() {
            return Err(StatementContentError::NoCredentialQuery);
        }
        for credential in &query.credentials {
            if credential.meta.vct_values.is_empty() {
                return Err(StatementContentError::NoCredentialType(
                    credential.id.clone(),
                ));
            }
        }
        Ok(())
    }
}

/// Checks the form only. The signature, the issuer and the validity period are not verified, and
/// the rules for the content are not checked. To check all of this, parse the JWT as a
/// [`TrustStatement`][super::TrustStatement] and call [`verify`][super::TrustStatement::verify].
/// [`check_content_rules`][Self::check_content_rules] is no substitute: it only checks the rules
/// for the content.
///
/// # Errors
///
/// Returns a [`TrustStatementError`] if the text is not a well-formed statement of this type.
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
            "sub": "did:webvh:QmVerifierxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:verifier.example.com",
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
            "kid": "did:webvh:Qmissuerxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:transparency.example.com#assert-key-01",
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
        assert_eq!(statement.check_content_rules(), Ok(()));
    }

    #[test]
    fn a_credential_query_may_name_no_claims() {
        let mut payload = payload();
        let credential = &mut payload["request"]["query"]["credentials"][0];
        credential.as_object_mut().unwrap().remove("claims");

        let statement = parse(&payload).unwrap();

        assert!(statement.request.query.credentials[0].claims.is_empty());
        assert_eq!(statement.check_content_rules(), Ok(()));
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
        assert_eq!(parse(&payload).unwrap().check_content_rules(), Ok(()));

        payload["purpose_name#de-CH"] = json!("ä".repeat(41));
        assert_eq!(
            parse(&payload).unwrap().check_content_rules(),
            Err(StatementContentError::TextTooLong {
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
            parse(&without_type).unwrap().check_content_rules(),
            Err(StatementContentError::NoCredentialType("eid".into()))
        );

        let mut without_credentials = payload();
        without_credentials["request"]["query"]["credentials"] = json!([]);
        assert_eq!(
            parse(&without_credentials).unwrap().check_content_rules(),
            Err(StatementContentError::NoCredentialQuery)
        );
    }
}
