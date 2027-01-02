use std::str::FromStr;

use serde_json::{Map, Value};

use crate::did::DID;
use crate::statuslist::StatusListPointer;

use super::{
    LocalizedText, StatementEnvelope, TrustStatementError, required_bool, status_list_pointer,
    subject, wrong_type,
};

/// JWT header `typ` of an identity trust statement.
pub const IDENTITY_TRUST_STATEMENT_TYP: &str = "swiyu-identity-trust-statement+jwt";

/// An identifier of the subject in a public register, e.g. the Swiss UID
/// (`type` `UID`, `value` `CHE-123.456.789`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryId {
    /// The type of the register, e.g. `UID`.
    pub type_: String,
    /// The identifier in the register.
    pub value: String,
}

/// An identity trust statement (Trust Protocol 2.0): the trust statement
/// issuer vouches that the DID in `sub` belongs to the real-world entity
/// `entity_name`.
///
/// Parsing does not verify the statement, see [`from_str`][Self::from_str].
#[derive(Debug, Clone)]
pub struct IdentityTrustStatement {
    envelope: StatementEnvelope,
    sub: DID,
    entity_name: LocalizedText,
    is_state_actor: bool,
    registry_ids: Vec<RegistryId>,
    status: StatusListPointer,
}

impl IdentityTrustStatement {
    /// The parts all statements have: issuer, validity period and signature.
    pub fn envelope(&self) -> &StatementEnvelope {
        &self.envelope
    }

    /// The DID the statement is about.
    pub fn subject(&self) -> &DID {
        &self.sub
    }

    /// The name of the entity, from `entity_name` and the `entity_name#<tag>`
    /// claims.
    pub fn entity_name(&self) -> &LocalizedText {
        &self.entity_name
    }

    /// Whether the subject is a government-approved state actor.
    pub fn is_state_actor(&self) -> bool {
        self.is_state_actor
    }

    /// The identifiers of the subject in public registers. Empty if the statement names none.
    pub fn registry_ids(&self) -> &[RegistryId] {
        &self.registry_ids
    }

    /// Where to check whether the statement has been revoked.
    pub fn status(&self) -> &StatusListPointer {
        &self.status
    }
}

/// Checks the form only. The signature, the issuer, the validity period and the revocation status
/// are not verified. To verify them, parse the JWT as a
/// [`TrustStatement`][super::TrustStatement] and call [`verify`][super::TrustStatement::verify].
///
/// # Errors
///
/// Returns a [`TrustStatementError`] if the text is not a well-formed statement of this type.
impl FromStr for IdentityTrustStatement {
    type Err = TrustStatementError;

    fn from_str(jwt: &str) -> Result<Self, Self::Err> {
        let (envelope, payload) = StatementEnvelope::parse(jwt, IDENTITY_TRUST_STATEMENT_TYP)?;

        Ok(Self {
            sub: subject(&payload)?,
            entity_name: LocalizedText::from_claims(&payload, "entity_name")?,
            is_state_actor: required_bool(&payload, "is_state_actor")?,
            registry_ids: registry_ids(&payload)?,
            status: status_list_pointer(&payload)?,
            envelope,
        })
    }
}

fn registry_ids(payload: &Map<String, Value>) -> Result<Vec<RegistryId>, TrustStatementError> {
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
    use std::collections::BTreeMap;

    use super::*;
    use crate::jws::CompactJwsError;
    use crate::truststatement::ValidityPeriod;
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use serde_json::json;

    const ISSUER: &str =
        "did:webvh:Qmissuerxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:trust.example.com";
    const SUBJECT: &str =
        "did:webvh:QmSubjectxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:actor.example.com";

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
    ) -> Result<IdentityTrustStatement, TrustStatementError> {
        jwt(header, payload).parse()
    }

    #[test]
    fn all_claims_are_parsed() {
        let statement = parse(&header(), &payload()).unwrap();

        assert_eq!(statement.envelope.issuer().to_string(), ISSUER);
        assert_eq!(
            statement.envelope.kid.to_string(),
            format!("{ISSUER}#assert-key-01")
        );
        assert_eq!(
            statement.envelope.profile_version,
            "swiss-profile-trust:1.0.0"
        );
        assert_eq!(statement.sub.to_string(), SUBJECT);
        assert_eq!(
            statement.envelope.jti,
            "07f289d5-8b1f-4604-bf72-53bdcb71ee05"
        );
        assert_eq!(
            statement.envelope.validity,
            ValidityPeriod {
                iat: 1690360968,
                nbf: Some(1690360968),
                exp: 1753432968,
            }
        );
        assert_eq!(statement.entity_name.default, "John Smith's Smithery");
        assert_eq!(
            statement.entity_name.localized,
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
        assert_eq!(statement.envelope.signature, b"signature-not-verified-here");
    }

    #[test]
    fn signing_input_is_the_received_header_and_payload() {
        let text = jwt(&header(), &payload());
        let statement: IdentityTrustStatement = text.parse().unwrap();
        let (signing_input, _) = text.rsplit_once('.').unwrap();
        assert_eq!(statement.envelope.signing_input, signing_input);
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
        assert_eq!(statement.envelope.validity.nbf, None);
        assert!(statement.registry_ids.is_empty());
        assert!(statement.entity_name.localized.is_empty());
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
                Err(TrustStatementError::MissingClaim(name)) => assert_eq!(name, claim),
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
                Err(TrustStatementError::WrongClaimType(name)) => assert_eq!(name, claim),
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
            TrustStatementError::TrustProtocol1Statement
        ));
        assert!(error.to_string().contains("Trust Protocol 1.0"));
    }

    #[test]
    fn another_statement_type_is_rejected_by_its_typ() {
        let mut header = header();
        header["typ"] = json!("swiyu-verification-query-public-statement+jwt");
        let error = parse(&header, &payload()).unwrap_err();
        assert!(matches!(
            error,
            TrustStatementError::UnexpectedTyp {
                expected: IDENTITY_TRUST_STATEMENT_TYP,
                ..
            }
        ));
    }

    #[test]
    fn other_profile_versions_are_rejected() {
        let mut header = header();
        header["profile_version"] = json!("swiss-profile-trust:2.0.0");
        assert!(matches!(
            parse(&header, &payload()),
            Err(TrustStatementError::UnsupportedProfileVersion(_))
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
            Err(TrustStatementError::UnsupportedAlg(_))
        ));
    }

    #[test]
    fn kid_must_name_a_key() {
        let mut header = header();
        header["kid"] = json!(ISSUER);
        assert!(matches!(
            parse(&header, &payload()),
            Err(TrustStatementError::InvalidKid { .. })
        ));
    }

    #[test]
    fn sub_must_be_a_did() {
        let mut payload = payload();
        payload["sub"] = json!("not a DID");
        assert!(matches!(
            parse(&header(), &payload),
            Err(TrustStatementError::InvalidSubject { .. })
        ));
    }

    #[test]
    fn missing_header_field_is_reported() {
        let mut header = header();
        header.as_object_mut().unwrap().remove("profile_version");
        assert!(matches!(
            parse(&header, &payload()),
            Err(TrustStatementError::MissingHeaderField("profile_version"))
        ));
    }

    #[test]
    fn malformed_jwt_is_rejected() {
        assert!(matches!(
            "only.two".parse::<IdentityTrustStatement>(),
            Err(TrustStatementError::Jws(CompactJwsError::Shape { got: 2 }))
        ));
        assert!(matches!(
            "!!.e30.e30".parse::<IdentityTrustStatement>(),
            Err(TrustStatementError::Jws(CompactJwsError::Base64 {
                segment: "header",
                ..
            }))
        ));
    }

    #[test]
    fn malformed_status_pointer_is_rejected() {
        let mut payload = payload();
        payload["status"]["status_list"] = json!({ "uri": "https://status.example.com/1.jwt" });
        assert!(matches!(
            parse(&header(), &payload),
            Err(TrustStatementError::StatusListPointer(_))
        ));
    }
}
