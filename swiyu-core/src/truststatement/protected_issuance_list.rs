use std::str::FromStr;

use crate::statuslist::StatusListPointer;

use super::{StatementEnvelope, TrustStatementError, required_strings, status_list_pointer};

/// JWT header `typ` of a protected issuance trust list statement.
pub const PROTECTED_ISSUANCE_TRUST_LIST_TYP: &str =
    "swiyu-protected-issuance-trust-list-statement+jwt";

/// A protected issuance trust list statement, piTLS (Trust Protocol 2.0): the
/// credential types that only an issuer with a protected issuance authorization
/// may issue.
///
/// Parsing does not verify the list, see [`from_str`][Self::from_str].
#[derive(Debug, Clone)]
pub struct ProtectedIssuanceTrustList {
    envelope: StatementEnvelope,
    vct_values: Vec<String>,
    status: StatusListPointer,
}

impl ProtectedIssuanceTrustList {
    /// The parts all statements have: issuer, validity period and signature.
    pub fn envelope(&self) -> &StatementEnvelope {
        &self.envelope
    }

    /// The protected credential types.
    pub fn vct_values(&self) -> &[String] {
        &self.vct_values
    }

    /// Where to check whether the statement has been revoked.
    pub fn status(&self) -> &StatusListPointer {
        &self.status
    }
}

/// Checks the form only. The signature, the issuer, the validity period and the revocation status
/// are not verified. To verify them, parse the JWT as a [`TrustList`][super::TrustList] and call
/// [`verify`][super::TrustList::verify].
///
/// # Errors
///
/// Returns a [`TrustStatementError`] if the text is not a well-formed list of this type.
impl FromStr for ProtectedIssuanceTrustList {
    type Err = TrustStatementError;

    fn from_str(jwt: &str) -> Result<Self, Self::Err> {
        let (envelope, payload) = StatementEnvelope::parse(jwt, PROTECTED_ISSUANCE_TRUST_LIST_TYP)?;
        Ok(Self {
            vct_values: required_strings(&payload, "vct_values")?,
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

    fn parse(vct_values: Value) -> Result<ProtectedIssuanceTrustList, TrustStatementError> {
        let header = json!({
            "typ": PROTECTED_ISSUANCE_TRUST_LIST_TYP,
            "profile_version": "swiss-profile-trust:1.0.0",
            "alg": "ES256",
            "kid": "did:webvh:Qmissuerxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:trust.example.com#assert-key-01",
        });
        let payload = json!({
            "jti": "07f289d5-8b1f-4604-bf72-53bdcb71ee05",
            "iat": 1690360968u64,
            "exp": 1753432968u64,
            "status": { "status_list": { "idx": 3, "uri": "https://status.example.com/1.jwt" } },
            "vct_values": vct_values,
        });
        let encode = |value: &Value| URL_SAFE_NO_PAD.encode(value.to_string());
        format!("{}.{}.c2ln", encode(&header), encode(&payload)).parse()
    }

    #[test]
    fn the_credential_types_are_parsed() {
        let list = parse(json!(["urn:vct:a", "urn:vct:b"])).unwrap();
        assert_eq!(list.vct_values, ["urn:vct:a", "urn:vct:b"]);
        assert_eq!(list.status.idx(), 3);
        assert!(parse(json!([])).unwrap().vct_values.is_empty());
    }

    #[test]
    fn anything_but_an_array_of_strings_is_rejected() {
        for vct_values in [json!("urn:vct:a"), json!([1])] {
            assert!(matches!(
                parse(vct_values),
                Err(TrustStatementError::WrongClaimType(_))
            ));
        }
    }
}
