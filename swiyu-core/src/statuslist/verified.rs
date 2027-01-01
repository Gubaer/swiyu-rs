use std::str::FromStr;

use serde_json::{Map, Value};

use super::{STATUSLIST_JWT_TYP, StatusList, StatusListError, StatusListPointer, StatusValue};
use crate::did::DID;
use crate::didlog::{IssuerSignatureError, VerifiedDIDLog};
use crate::jws::{ALG_ES256, CompactJws, CompactJwsError};
use crate::key_id::{KeyIdError, VerificationMethodId};
use crate::truststatement::{ValidityError, check_validity};

/// A status list whose JWT was verified: its signature, issuer, URL and expiry.
///
/// See the [module][super] for an example.
#[derive(Debug, Clone)]
pub struct VerifiedStatusList {
    issuer: DID,
    url: String,
    not_before: Option<u64>,
    expires: u64,
    list: StatusList,
}

/// The reason why a status list JWT cannot be relied on.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StatusListJwtError {
    /// The text is not a well-formed compact JWS.
    #[error("{0}")]
    Jws(#[from] CompactJwsError),
    /// The header `typ`, given as value, is not [`STATUSLIST_JWT_TYP`].
    #[error("unexpected typ '{}' (expected {STATUSLIST_JWT_TYP})", .0.as_deref().unwrap_or("(missing)"))]
    UnexpectedTyp(Option<String>),
    /// The header `alg`, given as value, is not ES256.
    #[error("unsupported alg '{}' (expected {ALG_ES256})", .0.as_deref().unwrap_or("(missing)"))]
    UnsupportedAlg(Option<String>),
    /// The header does not name the key.
    #[error("missing 'kid' in header")]
    MissingKid,
    /// The header `kid` is not `<issuer DID>#<key id>`.
    #[error("kid '{kid}' is invalid: {source}")]
    InvalidKid {
        /// The `kid`.
        kid: String,
        /// The underlying error.
        #[source]
        source: KeyIdError,
    },
    /// The expected issuer did not sign the JWT.
    #[error("{0}")]
    Signature(#[from] IssuerSignatureError),
    /// A claim is missing or has the wrong type. The value says which one.
    #[error("{0}")]
    InvalidClaim(&'static str),
    /// The list was issued for another URL, given as value.
    #[error("the status list was issued for '{0}'")]
    UrlMismatch(String),
    /// The JWT is not yet valid or has expired.
    #[error("{0}")]
    Validity(#[from] ValidityError),
    /// The payload does not contain a status list.
    #[error("payload is missing the `status_list` member")]
    MissingStatusList,
    /// The list cannot be read, or does not have the requested slot.
    #[error("{0}")]
    List(#[from] StatusListError),
}

impl VerifiedStatusList {
    /// Verifies a status list JWT and reads the list in it.
    ///
    /// - `jwt` is the content fetched from `url`, the [`uri`][StatusListPointer::uri] of the
    ///   pointer.
    /// - `issuer` is the verified log of the DID that issued the credential or statement the
    ///   pointer comes from.
    /// - `now` is the current time in Unix seconds.
    ///
    /// The signature alone would let the server hide a revocation: it could send an outdated list,
    /// or another list of the same issuer.
    ///
    /// # Errors
    ///
    /// Returns a [`StatusListJwtError`] if the JWT is malformed, was not signed by `issuer`, was
    /// issued for another URL, is not valid at the time `now`, or does not contain a valid list.
    pub fn from_jwt(
        jwt: &str,
        url: &str,
        issuer: &VerifiedDIDLog,
        now: u64,
    ) -> Result<Self, StatusListJwtError> {
        let jws = CompactJws::from_str(jwt.trim())?;
        let kid = check_header(&jws.header)?;
        issuer.verify_signature(&kid, &jws.signing_input, &jws.signature)?;

        let sub = jws
            .payload
            .get("sub")
            .and_then(Value::as_str)
            .ok_or(StatusListJwtError::InvalidClaim("missing 'sub' in payload"))?;
        if sub != url {
            return Err(StatusListJwtError::UrlMismatch(sub.to_string()));
        }
        let expires = jws.payload.get("exp").and_then(Value::as_u64).ok_or(
            StatusListJwtError::InvalidClaim("missing or non-numeric 'exp' in payload"),
        )?;
        let not_before = match jws.payload.get("nbf") {
            Some(value) => Some(value.as_u64().ok_or(StatusListJwtError::InvalidClaim(
                "non-numeric 'nbf' in payload",
            ))?),
            None => None,
        };
        check_validity(not_before, expires, now)?;

        let list = jws
            .payload
            .get("status_list")
            .ok_or(StatusListJwtError::MissingStatusList)?;
        Ok(Self {
            issuer: issuer.did().clone(),
            url: url.to_string(),
            not_before,
            expires,
            list: StatusList::try_from(list)?,
        })
    }

    /// The DID that issued the list.
    pub fn issuer(&self) -> &DID {
        &self.issuer
    }

    /// The list. Prefer [`status_of`][Self::status_of] to look up a status.
    pub fn list(&self) -> &StatusList {
        &self.list
    }

    /// The status of the credential or statement that contains `pointer`, at the time `now` in Unix
    /// seconds.
    ///
    /// # Errors
    ///
    /// Returns [`StatusListJwtError::UrlMismatch`] if `pointer` points to another list,
    /// [`StatusListJwtError::Validity`] if the list has expired since it was verified, and
    /// [`StatusListJwtError::List`] if it does not have the slot.
    pub fn status_of(
        &self,
        pointer: &StatusListPointer,
        now: u64,
    ) -> Result<StatusValue, StatusListJwtError> {
        if pointer.uri() != self.url {
            return Err(StatusListJwtError::UrlMismatch(self.url.clone()));
        }
        check_validity(self.not_before, self.expires, now)?;
        Ok(self.list.value_at(pointer.idx())?)
    }
}

fn check_header(header: &Map<String, Value>) -> Result<VerificationMethodId, StatusListJwtError> {
    let field = |name| header.get(name).and_then(Value::as_str);
    let typ = field("typ");
    if typ != Some(STATUSLIST_JWT_TYP) {
        return Err(StatusListJwtError::UnexpectedTyp(typ.map(String::from)));
    }
    let alg = field("alg");
    if alg != Some(ALG_ES256) {
        return Err(StatusListJwtError::UnsupportedAlg(alg.map(String::from)));
    }
    let kid = field("kid").ok_or(StatusListJwtError::MissingKid)?;
    VerificationMethodId::from_str(kid).map_err(|source| StatusListJwtError::InvalidKid {
        kid: kid.to_string(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::test_support::{NOW, issuer, p256_key, signed_jwt};

    const URL: &str = "https://status.example.com/list.jwt";

    fn header(issuer: &VerifiedDIDLog) -> Value {
        json!({
            "typ": "statuslist+jwt",
            "alg": "ES256",
            "kid": format!("{}#assert-key-01", issuer.did())
        })
    }

    // Slot 3 is revoked.
    fn payload() -> Value {
        let mut list = StatusList::new(2, 16).unwrap();
        list.set_at(3, StatusValue::Revoked).unwrap();
        json!({
            "sub": URL,
            "nbf": NOW - 3600,
            "exp": NOW + 3600,
            "status_list": Value::from(&list),
        })
    }

    fn pointer(idx: u64, uri: &str) -> StatusListPointer {
        StatusListPointer::try_from(&json!({ "idx": idx, "uri": uri })).unwrap()
    }

    #[test]
    fn status_is_read_from_a_verified_list() {
        let issuer = issuer();
        let jwt = signed_jwt(&header(&issuer), &payload(), &p256_key(2));
        let list = VerifiedStatusList::from_jwt(&jwt, URL, &issuer, NOW).unwrap();

        assert_eq!(list.issuer(), issuer.did());
        assert_eq!(
            list.status_of(&pointer(0, URL), NOW).unwrap(),
            StatusValue::Valid
        );
        assert_eq!(
            list.status_of(&pointer(3, URL), NOW).unwrap(),
            StatusValue::Revoked
        );
        assert!(matches!(
            list.status_of(&pointer(16, URL), NOW),
            Err(StatusListJwtError::List(
                StatusListError::IdxOutOfRange { .. }
            ))
        ));
        assert!(matches!(
            list.status_of(&pointer(0, "https://status.example.com/other.jwt"), NOW),
            Err(StatusListJwtError::UrlMismatch(_))
        ));
        assert!(matches!(
            list.status_of(&pointer(0, URL), NOW + 3600),
            Err(StatusListJwtError::Validity(ValidityError::Expired(_)))
        ));
    }

    #[test]
    fn list_signed_with_another_key_is_rejected() {
        let issuer = issuer();
        let jwt = signed_jwt(&header(&issuer), &payload(), &p256_key(3));
        assert!(matches!(
            VerifiedStatusList::from_jwt(&jwt, URL, &issuer, NOW),
            Err(StatusListJwtError::Signature(
                IssuerSignatureError::SignatureMismatch
            ))
        ));
    }

    #[test]
    fn list_with_an_unacceptable_header_is_rejected() {
        let issuer = issuer();
        for (field, value, message) in [
            (
                "typ",
                Value::Null,
                "unexpected typ '(missing)' (expected statuslist+jwt)",
            ),
            (
                "typ",
                json!("JWT"),
                "unexpected typ 'JWT' (expected statuslist+jwt)",
            ),
            (
                "alg",
                Value::Null,
                "unsupported alg '(missing)' (expected ES256)",
            ),
            (
                "alg",
                json!("none"),
                "unsupported alg 'none' (expected ES256)",
            ),
            ("kid", Value::Null, "missing 'kid' in header"),
        ] {
            let mut header = header(&issuer);
            header[field] = value;
            let jwt = signed_jwt(&header, &payload(), &p256_key(2));
            let error = VerifiedStatusList::from_jwt(&jwt, URL, &issuer, NOW).unwrap_err();
            assert_eq!(error.to_string(), message);
        }
    }

    #[test]
    fn outdated_or_swapped_list_is_rejected() {
        let issuer = issuer();
        for (claim, value) in [
            ("sub", Value::Null),
            ("sub", json!("https://status.example.com/another-list.jwt")),
            ("exp", Value::Null),
            ("exp", json!(NOW)),
            ("nbf", json!(NOW + 1)),
            ("nbf", json!("soon")),
        ] {
            let mut payload = payload();
            payload[claim] = value;
            let jwt = signed_jwt(&header(&issuer), &payload, &p256_key(2));
            let result = VerifiedStatusList::from_jwt(&jwt, URL, &issuer, NOW);
            assert!(
                matches!(
                    result,
                    Err(StatusListJwtError::InvalidClaim(_)
                        | StatusListJwtError::UrlMismatch(_)
                        | StatusListJwtError::Validity(_))
                ),
                "{payload}"
            );
        }
    }

    #[test]
    fn jwt_without_the_list_is_rejected() {
        let issuer = issuer();
        let mut payload = payload();
        payload.as_object_mut().unwrap().remove("status_list");
        let jwt = signed_jwt(&header(&issuer), &payload, &p256_key(2));
        assert!(matches!(
            VerifiedStatusList::from_jwt(&jwt, URL, &issuer, NOW),
            Err(StatusListJwtError::MissingStatusList)
        ));
    }
}
