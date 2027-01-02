use std::str::FromStr;

use crate::did::DID;
use crate::statuslist::StatusListPointer;

use super::{
    LocalizedText, StatementEnvelope, TrustStatementError, required_array, required_string,
    status_list_pointer, wrong_type,
};

/// JWT header `typ` of a non-compliance trust list statement.
pub const NON_COMPLIANCE_TRUST_LIST_TYP: &str = "swiyu-non-compliance-trust-list-statement+jwt";

/// A non-compliance trust list statement, ncTLS (Trust Protocol 2.0): the known
/// bad actors of the ecosystem.
///
/// Parsing does not verify the list, see [`from_str`][Self::from_str].
#[derive(Debug, Clone)]
pub struct NonComplianceTrustList {
    envelope: StatementEnvelope,
    non_compliant_actors: Vec<NonCompliantActor>,
    status: StatusListPointer,
}

/// An entry of a [`NonComplianceTrustList`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct NonCompliantActor {
    /// The DID of the actor. Kept as a string, so that an actor with another DID
    /// method does not make the whole list unreadable.
    pub actor: String,
    /// When the actor was put on the list, in RFC 3339 format.
    pub flagged_at: String,
    /// Why the actor is on the list.
    pub reason: LocalizedText,
}

impl NonComplianceTrustList {
    /// The parts all statements have: issuer, validity period and signature.
    pub fn envelope(&self) -> &StatementEnvelope {
        &self.envelope
    }

    /// The actors on the list. See [`entry_of`][Self::entry_of] to look one up.
    pub fn non_compliant_actors(&self) -> &[NonCompliantActor] {
        &self.non_compliant_actors
    }

    /// Where to check whether the statement has been revoked.
    pub fn status(&self) -> &StatusListPointer {
        &self.status
    }

    /// The entry of `did`; `None` if it is not on the list.
    pub fn entry_of(&self, did: &DID) -> Option<&NonCompliantActor> {
        let did = did.to_string();
        self.non_compliant_actors
            .iter()
            .find(|entry| entry.actor == did)
    }
}

/// Checks the form only. The signature, the issuer, the validity period and the revocation status
/// are not verified. To verify them, parse the JWT as a [`TrustList`][super::TrustList] and call
/// [`verify`][super::TrustList::verify].
///
/// # Errors
///
/// Returns a [`TrustStatementError`] if the text is not a well-formed list of this type.
impl FromStr for NonComplianceTrustList {
    type Err = TrustStatementError;

    fn from_str(jwt: &str) -> Result<Self, Self::Err> {
        let (envelope, payload) = StatementEnvelope::parse(jwt, NON_COMPLIANCE_TRUST_LIST_TYP)?;
        let mut non_compliant_actors = Vec::new();
        for entry in required_array(&payload, "non_compliant_actors")? {
            let entry = entry
                .as_object()
                .ok_or_else(|| wrong_type("non_compliant_actors"))?;
            non_compliant_actors.push(NonCompliantActor {
                actor: required_string(entry, "actor")?,
                flagged_at: required_string(entry, "flagged_at")?,
                reason: LocalizedText::from_claims(entry, "reason")?,
            });
        }
        Ok(Self {
            non_compliant_actors,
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

    fn parse(non_compliant_actors: Value) -> Result<NonComplianceTrustList, TrustStatementError> {
        let header = json!({
            "typ": NON_COMPLIANCE_TRUST_LIST_TYP,
            "profile_version": "swiss-profile-trust:1.0.0",
            "alg": "ES256",
            "kid": "did:webvh:Qmissuerxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:trust.example.com#assert-key-01",
        });
        let payload = json!({
            "jti": "07f289d5-8b1f-4604-bf72-53bdcb71ee05",
            "iat": 1690360968u64,
            "exp": 1753432968u64,
            "status": { "status_list": { "idx": 3, "uri": "https://status.example.com/1.jwt" } },
            "non_compliant_actors": non_compliant_actors,
        });
        let encode = |value: &Value| URL_SAFE_NO_PAD.encode(value.to_string());
        format!("{}.{}.c2ln", encode(&header), encode(&payload)).parse()
    }

    fn entry(actor: &str) -> Value {
        json!({
            "actor": actor,
            "flagged_at": "2026-12-01T08:00:00Z",
            "reason": "Phishing",
            "reason#de-CH": "Phishing-Versuche"
        })
    }

    #[test]
    fn an_actor_is_found_by_its_did() {
        let listed = "did:webvh:QmBadxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:bad.example.com";
        // The entry with another DID method does not get in the way.
        let list = parse(json!([
            entry("did:tdw:QmOld:old.example.com"),
            entry(listed)
        ]))
        .unwrap();

        let found = list.entry_of(&listed.parse().unwrap()).unwrap();

        assert_eq!(found.flagged_at, "2026-12-01T08:00:00Z");
        assert_eq!(found.reason.default, "Phishing");
        assert_eq!(found.reason.localized["de-CH"], "Phishing-Versuche");
        let other = "did:webvh:QmBadxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:other.example.com"
            .parse()
            .unwrap();
        assert_eq!(list.entry_of(&other), None);
    }

    // Skipping such an entry could hide a bad actor.
    #[test]
    fn a_malformed_entry_makes_the_list_malformed() {
        for member in ["actor", "flagged_at", "reason"] {
            let mut malformed =
                entry("did:webvh:QmBadxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:bad.example.com");
            malformed.as_object_mut().unwrap().remove(member);
            assert!(matches!(
                parse(json!([malformed])),
                Err(TrustStatementError::MissingClaim(name)) if name == member
            ));
        }
        assert!(matches!(
            parse(json!([
                "did:webvh:QmBadxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:bad.example.com"
            ])),
            Err(TrustStatementError::WrongClaimType(_))
        ));
    }
}
