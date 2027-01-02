use std::str::FromStr;

use crate::did::DID;
use crate::statuslist::StatusListPointer;

use super::{
    StatementContentError, StatementEnvelope, TrustStatementError, required_strings,
    status_list_pointer, subject,
};

/// JWT header `typ` of a protected verification authorization trust statement.
pub const PROTECTED_VERIFICATION_AUTHORIZATION_TYP: &str =
    "swiyu-protected-verification-authorization-trust-statement+jwt";

/// A protected verification authorization trust statement, pvaTS (Trust
/// Protocol 2.0): the verifier in `sub` may request protected fields of
/// credentials, such as the social security number.
///
/// Parsing does not verify the statement, see [`from_str`][Self::from_str].
#[derive(Debug, Clone)]
pub struct ProtectedVerificationAuthorization {
    envelope: StatementEnvelope,
    sub: DID,
    authorized_fields: Vec<String>,
    status: StatusListPointer,
}

impl ProtectedVerificationAuthorization {
    /// The parts all statements have: issuer, validity period and signature.
    pub fn envelope(&self) -> &StatementEnvelope {
        &self.envelope
    }

    /// The DID of the verifier.
    pub fn subject(&self) -> &DID {
        &self.sub
    }

    /// The names of the protected fields.
    pub fn authorized_fields(&self) -> &[String] {
        &self.authorized_fields
    }

    /// Where to check whether the statement has been revoked.
    pub fn status(&self) -> &StatusListPointer {
        &self.status
    }

    /// Checks only that the statement names at least one field, as the Trust Protocol requires.
    ///
    /// Does not verify the signature, the issuer, the validity period or the revocation status. A
    /// statement that passes is not yet one to trust, see
    /// [`TrustStatement::verify`][super::TrustStatement::verify].
    ///
    /// Not part of parsing, so that a statement breaking this rule can still be shown.
    ///
    /// # Errors
    ///
    /// Returns [`StatementContentError::NoAuthorizedField`] if it names none.
    pub fn check_content_rules(&self) -> Result<(), StatementContentError> {
        if self.authorized_fields.is_empty() {
            return Err(StatementContentError::NoAuthorizedField);
        }
        Ok(())
    }
}

/// Checks the form only. The signature, the issuer, the validity period and the revocation status
/// are not verified, and the rules for the content are not checked. To check all of this, parse the
/// JWT as a [`TrustStatement`][super::TrustStatement] and call
/// [`verify`][super::TrustStatement::verify].
/// [`check_content_rules`][Self::check_content_rules] is no substitute: it only checks the rules
/// for the content.
///
/// # Errors
///
/// Returns a [`TrustStatementError`] if the text is not a well-formed statement of this type.
impl FromStr for ProtectedVerificationAuthorization {
    type Err = TrustStatementError;

    fn from_str(jwt: &str) -> Result<Self, Self::Err> {
        let (envelope, payload) =
            StatementEnvelope::parse(jwt, PROTECTED_VERIFICATION_AUTHORIZATION_TYP)?;
        Ok(Self {
            sub: subject(&payload)?,
            authorized_fields: required_strings(&payload, "authorized_fields")?,
            status: status_list_pointer(&payload)?,
            envelope,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use serde_json::{Value, json};

    fn payload() -> Value {
        json!({
            "sub": "did:webvh:QmVerifierxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:verifier.example.com",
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
            "kid": "did:webvh:Qmissuerxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:trust.example.com#assert-key-01",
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
        assert_eq!(statement.check_content_rules(), Ok(()));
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
            parse(&payload).unwrap().check_content_rules(),
            Err(StatementContentError::NoAuthorizedField)
        );
    }
}
