use std::str::FromStr;

use crate::did::DID;
use crate::statuslist::StatusListPointer;

use super::{
    LocalizedText, StatementContentError, StatementEnvelope, TrustStatementError, required_claim,
    required_string, status_list_pointer, subject, wrong_type,
};

/// JWT header `typ` of a protected issuance authorization trust statement.
pub const PROTECTED_ISSUANCE_AUTHORIZATION_TYP: &str =
    "swiyu-protected-issuance-authorization-trust-statement+jwt";

/// Maximum length of `vct_name`, default or translation, in characters.
pub const VCT_NAME_MAX_CHARS: usize = 40;
/// Maximum length of `reason`, default or translation, in characters.
pub const ISSUANCE_REASON_MAX_CHARS: usize = 1000;

/// A protected issuance authorization trust statement, piaTS (Trust Protocol
/// 2.0): the issuer in `sub` may issue credentials of the protected type `vct`.
///
/// Parsing does not verify the statement, see [`from_str`][Self::from_str].
#[derive(Debug, Clone)]
pub struct ProtectedIssuanceAuthorization {
    envelope: StatementEnvelope,
    sub: DID,
    vct: String,
    vct_name: LocalizedText,
    reason: Option<LocalizedText>,
    status: StatusListPointer,
}

impl ProtectedIssuanceAuthorization {
    /// The parts all statements have: issuer, validity period and signature.
    pub fn envelope(&self) -> &StatementEnvelope {
        &self.envelope
    }

    /// The DID of the issuer.
    pub fn subject(&self) -> &DID {
        &self.sub
    }

    /// The credential type.
    pub fn vct(&self) -> &str {
        &self.vct
    }

    /// The name of the credential.
    pub fn vct_name(&self) -> &LocalizedText {
        &self.vct_name
    }

    /// Why the issuer may issue the credential.
    pub fn reason(&self) -> Option<&LocalizedText> {
        self.reason.as_ref()
    }

    /// Where to check whether the statement has been revoked.
    pub fn status(&self) -> &StatusListPointer {
        &self.status
    }

    /// Checks only that `vct_name` and `reason` are not longer than the Trust Protocol allows.
    ///
    /// Does not verify the signature, the issuer, the validity period or the revocation status. A
    /// statement that passes is not yet one to trust, see
    /// [`TrustStatement::verify`][super::TrustStatement::verify].
    ///
    /// Not part of parsing, so that a statement breaking this rule can still be shown.
    ///
    /// # Errors
    ///
    /// Returns [`StatementContentError::TextTooLong`] if `vct_name` or `reason` is too long.
    pub fn check_content_rules(&self) -> Result<(), StatementContentError> {
        self.vct_name.check_length("vct_name", VCT_NAME_MAX_CHARS)?;
        if let Some(reason) = &self.reason {
            reason.check_length("reason", ISSUANCE_REASON_MAX_CHARS)?;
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
impl FromStr for ProtectedIssuanceAuthorization {
    type Err = TrustStatementError;

    fn from_str(jwt: &str) -> Result<Self, Self::Err> {
        let (envelope, payload) =
            StatementEnvelope::parse(jwt, PROTECTED_ISSUANCE_AUTHORIZATION_TYP)?;
        let can_issue = required_claim(&payload, "can_issue")?
            .as_object()
            .ok_or_else(|| wrong_type("can_issue"))?;
        let reason = if can_issue.contains_key("reason") {
            Some(LocalizedText::from_claims(can_issue, "reason")?)
        } else {
            None
        };
        Ok(Self {
            sub: subject(&payload)?,
            vct: required_string(can_issue, "vct")?,
            vct_name: LocalizedText::from_claims(can_issue, "vct_name")?,
            reason,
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
            "sub": "did:webvh:Qmissuerxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:issuer.example.com",
            "jti": "07f289d5-8b1f-4604-bf72-53bdcb71ee05",
            "iat": 1690360968u64,
            "exp": 1753432968u64,
            "status": { "status_list": { "idx": 3, "uri": "https://status.example.com/1.jwt" } },
            "can_issue": {
                "vct": "urn:vct:example",
                "vct_name": "Example ID",
                "vct_name#de-CH": "Beispiel-ID",
                "reason": "Official issuer"
            }
        })
    }

    fn parse(payload: &Value) -> Result<ProtectedIssuanceAuthorization, TrustStatementError> {
        let header = json!({
            "typ": PROTECTED_ISSUANCE_AUTHORIZATION_TYP,
            "profile_version": "swiss-profile-trust:1.0.0",
            "alg": "ES256",
            "kid": "did:webvh:Qmissuerxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:trust.example.com#assert-key-01",
        });
        let encode = |value: &Value| URL_SAFE_NO_PAD.encode(value.to_string());
        format!("{}.{}.c2ln", encode(&header), encode(payload)).parse()
    }

    #[test]
    fn the_credential_type_is_parsed() {
        let statement = parse(&payload()).unwrap();

        assert_eq!(statement.vct, "urn:vct:example");
        assert_eq!(statement.vct_name.default, "Example ID");
        assert_eq!(statement.vct_name.localized["de-CH"], "Beispiel-ID");
        assert_eq!(
            statement.reason.as_ref().unwrap().default,
            "Official issuer"
        );
        assert_eq!(statement.status.idx(), 3);
        assert_eq!(statement.check_content_rules(), Ok(()));
    }

    #[test]
    fn only_the_reason_is_optional() {
        for member in ["vct", "vct_name"] {
            let mut payload = payload();
            payload["can_issue"].as_object_mut().unwrap().remove(member);
            assert!(
                matches!(parse(&payload), Err(TrustStatementError::MissingClaim(name)) if name == member)
            );
        }
        let mut payload = payload();
        payload["can_issue"]
            .as_object_mut()
            .unwrap()
            .remove("reason");
        assert_eq!(parse(&payload).unwrap().reason, None);

        payload["can_issue"] = json!("urn:vct:example");
        assert!(matches!(
            parse(&payload),
            Err(TrustStatementError::WrongClaimType(_))
        ));
    }

    #[test]
    fn too_long_texts_break_a_content_rule() {
        for (member, max) in [("vct_name#de-CH", 40), ("reason", 1000)] {
            let mut payload = payload();
            payload["can_issue"][member] = json!("ä".repeat(max));
            assert_eq!(parse(&payload).unwrap().check_content_rules(), Ok(()));
            payload["can_issue"][member] = json!("ä".repeat(max + 1));
            assert!(matches!(
                parse(&payload).unwrap().check_content_rules(),
                Err(StatementContentError::TextTooLong { .. })
            ));
        }
    }
}
