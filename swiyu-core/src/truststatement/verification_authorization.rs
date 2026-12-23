use std::str::FromStr;

use serde_json::Value;

use crate::did::DID;
use crate::statuslist::StatusListPointer;

use super::{
    StatementContentError, StatementEnvelope, TrustStatementError, required_claim,
    status_list_pointer, subject, wrong_type,
};

/// JWT header `typ` of a protected verification authorization trust statement.
pub const PROTECTED_VERIFICATION_AUTHORIZATION_TYP: &str =
    "swiyu-protected-verification-authorization-trust-statement+jwt";

/// A protected verification authorization trust statement, pvaTS (Trust
/// Protocol 2.0): the verifier in `sub` may request protected fields of
/// credentials, such as the social security number.
///
/// Parsing checks the statement's form only. The signature, the issuer, the
/// validity period and the revocation status are the caller's to check, and so
/// are the content rules, see [`check_content`][Self::check_content].
#[derive(Debug, Clone)]
pub struct ProtectedVerificationAuthorization {
    pub envelope: StatementEnvelope,
    /// The DID of the verifier.
    pub sub: DID,
    /// The names of the protected fields.
    pub authorized_fields: Vec<String>,
    /// Where to check whether the statement has been revoked.
    pub status: StatusListPointer,
}

impl ProtectedVerificationAuthorization {
    /// Checks the rule of the Trust Protocol that the statement names at least
    /// one field. Not part of parsing, so that a statement breaking it can still
    /// be shown.
    pub fn check_content(&self) -> Result<(), StatementContentError> {
        if self.authorized_fields.is_empty() {
            return Err(StatementContentError::NoAuthorizedField);
        }
        Ok(())
    }
}

impl FromStr for ProtectedVerificationAuthorization {
    type Err = TrustStatementError;

    fn from_str(jwt: &str) -> Result<Self, Self::Err> {
        let (envelope, payload) =
            StatementEnvelope::parse(jwt, PROTECTED_VERIFICATION_AUTHORIZATION_TYP)?;
        Ok(Self {
            sub: subject(&payload)?,
            authorized_fields: field_names(required_claim(&payload, "authorized_fields")?)?,
            status: status_list_pointer(&payload)?,
            envelope,
        })
    }
}

fn field_names(claim: &Value) -> Result<Vec<String>, TrustStatementError> {
    let entries = claim
        .as_array()
        .ok_or_else(|| wrong_type("authorized_fields"))?;
    let mut names = Vec::new();
    for entry in entries {
        let name = entry
            .as_str()
            .ok_or_else(|| wrong_type("authorized_fields"))?;
        names.push(name.to_string());
    }
    Ok(names)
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
            "status": { "status_list": { "idx": 3, "uri": "https://status.example.com/1.jwt" } },
            "authorized_fields": ["personal_administrative_number", "other"]
        })
    }

    fn parse(payload: &Value) -> Result<ProtectedVerificationAuthorization, TrustStatementError> {
        let header = json!({
            "typ": PROTECTED_VERIFICATION_AUTHORIZATION_TYP,
            "profile_version": "swiss-profile-trust:1.0.0",
            "alg": "ES256",
            "kid": "did:webvh:QmIssuer:trust.example.com#assert-key-01",
        });
        let encode = |value: &Value| URL_SAFE_NO_PAD.encode(value.to_string());
        format!("{}.{}.c2ln", encode(&header), encode(payload)).parse()
    }

    #[test]
    fn the_authorized_fields_are_parsed() {
        let statement = parse(&payload()).unwrap();

        assert_eq!(
            statement.authorized_fields,
            ["personal_administrative_number", "other"]
        );
        assert_eq!(statement.status.idx(), 3);
        assert_eq!(statement.check_content(), Ok(()));
    }

    #[test]
    fn required_claims_are_checked() {
        for claim in ["sub", "status", "authorized_fields"] {
            let mut payload = payload();
            payload.as_object_mut().unwrap().remove(claim);
            assert!(
                matches!(parse(&payload), Err(TrustStatementError::MissingClaim(name)) if name == claim)
            );
        }
    }

    #[test]
    fn fields_must_be_an_array_of_strings() {
        for fields in [json!("personal_administrative_number"), json!([1])] {
            let mut payload = payload();
            payload["authorized_fields"] = fields;
            assert!(matches!(
                parse(&payload),
                Err(TrustStatementError::WrongClaimType(_))
            ));
        }
    }

    #[test]
    fn a_statement_without_fields_breaks_a_content_rule() {
        let mut payload = payload();
        payload["authorized_fields"] = json!([]);
        assert_eq!(
            parse(&payload).unwrap().check_content(),
            Err(StatementContentError::NoAuthorizedField)
        );
    }
}
