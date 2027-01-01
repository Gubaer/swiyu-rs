// The checks a statement of the trust registry goes through, whatever its type: its issuer, its
// signature, its validity period and, if it has one, its status list.

use std::collections::HashMap;
use std::str::FromStr;

use reqwest::blocking::Client;
use serde_json::{Map, Value};
use swiyu_core::did::DID;
use swiyu_core::diddoc::{DIDDoc, VerificationRelationship};
use swiyu_core::didlog::DIDLog;
use swiyu_core::jws::{ALG_ES256, CompactJws, JwsVerifyError, VerifyingKey};
use swiyu_core::key_id::VerificationMethodId;
use swiyu_core::statuslist::{STATUSLIST_JWT_TYP, StatusList, StatusListPointer, StatusValue};
use swiyu_core::truststatement::{StatementEnvelope, ValidityPeriod};

use crate::cmd::didlog::{DIDLogSource, PersistedDIDLog};
use crate::cmd::http::{self, FetchOutcome};
use crate::unix_time;

use super::TrustError;

// Caches make a run fetch each issuer DID and each status-list URL at most once,
// however many statements reference them.
pub(crate) struct VerifyContext {
    // Fetches the status lists.
    http_client: Client,
    pub(crate) issuer_docs: HashMap<DID, DIDDoc>,
    // By issuer and URL. Holds only lists verified to be signed by that issuer.
    pub(crate) status_lists: HashMap<(DID, String), StatusList>,
}

impl VerifyContext {
    pub(crate) fn new(http_client: Client) -> Self {
        Self {
            http_client,
            issuer_docs: HashMap::new(),
            status_lists: HashMap::new(),
        }
    }
}

#[derive(Debug)]
pub(crate) enum Check {
    Ok(String),
    Fail(String),
    Skip(String),
}

impl Check {
    pub(crate) fn passed(&self) -> bool {
        matches!(self, Check::Ok(_))
    }

    pub(crate) fn marker(&self) -> &'static str {
        match self {
            Check::Ok(_) => "[ok]  ",
            Check::Fail(_) => "[fail]",
            Check::Skip(_) => "[skip]",
        }
    }

    pub(crate) fn message(&self) -> &str {
        match self {
            Check::Ok(message) | Check::Fail(message) | Check::Skip(message) => message,
        }
    }
}

// The result of the checks that do not depend on the type of the statement.
#[derive(Debug)]
pub(crate) struct EnvelopeChecks {
    pub(crate) issuer: Check,
    pub(crate) signature: Check,
    pub(crate) freshness: Check,
    // `None` for a statement without status list.
    pub(crate) status: Option<Check>,
}

impl EnvelopeChecks {
    // The checks with their labels, in the order they are shown.
    pub(crate) fn labelled(&self) -> Vec<(&'static str, &Check)> {
        let mut checks = vec![
            ("issuer:", &self.issuer),
            ("signature:", &self.signature),
            ("freshness:", &self.freshness),
        ];
        if let Some(check) = &self.status {
            checks.push(("status:", check));
        }
        checks
    }

    pub(crate) fn passed(&self) -> bool {
        self.labelled().iter().all(|(_, check)| check.passed())
    }
}

pub(crate) fn check_envelope(
    envelope: &StatementEnvelope,
    status: Option<&StatusListPointer>,
    expected_issuer: &DID,
    now: u64,
    context: &mut VerifyContext,
) -> Result<EnvelopeChecks, TrustError> {
    let issuer_check = check_issuer(envelope, expected_issuer);

    // The issuer's key is only fetched for an issuer that is trusted anyway.
    let signature_check = if issuer_check.passed() {
        verify_signature(envelope, context)?
    } else {
        Check::Skip("(issuer mismatch)".into())
    };

    // The status list is only meaningful if the signature is trusted.
    let status_check = match status {
        None => None,
        Some(pointer) if signature_check.passed() => {
            Some(check_status(pointer, expected_issuer, now, context)?)
        }
        Some(_) => Some(Check::Skip(
            "(would only matter if signature were trusted)".into(),
        )),
    };

    Ok(EnvelopeChecks {
        issuer: issuer_check,
        signature: signature_check,
        freshness: check_freshness(&envelope.validity, now),
        status: status_check,
    })
}

fn check_issuer(envelope: &StatementEnvelope, expected_issuer: &DID) -> Check {
    if envelope.issuer() == expected_issuer {
        Check::Ok("matches expected issuer".into())
    } else {
        Check::Fail(format!(
            "{} (does not match expected issuer)",
            envelope.issuer()
        ))
    }
}

fn verify_signature(
    envelope: &StatementEnvelope,
    context: &mut VerifyContext,
) -> Result<Check, TrustError> {
    // Parsing guarantees ES256 and a kid of the form `<issuer DID>#<key id>`.
    let doc = load_issuer_doc(envelope.issuer(), &mut context.issuer_docs)?;
    let key = match find_verifying_key(doc, &envelope.kid) {
        Ok(key) => key,
        Err(error) => return Ok(Check::Fail(error.to_string())),
    };

    match key.verify(envelope.signing_input.as_bytes(), &envelope.signature) {
        Ok(()) => Ok(Check::Ok(format!("valid (kid: {})", envelope.kid))),
        Err(JwsVerifyError::InvalidSignatureLength { .. }) => Ok(Check::Fail(
            "signature bytes are not a valid ES256 signature".into(),
        )),
        Err(_) => Ok(Check::Fail("signature does not verify".into())),
    }
}

fn check_freshness(validity: &ValidityPeriod, now: u64) -> Check {
    if let Some(not_before) = validity.nbf
        && now < not_before
    {
        return Check::Fail(format!(
            "now < nbf ({} < {})",
            unix_time::iso8601(now),
            unix_time::iso8601(not_before)
        ));
    }
    if now >= validity.exp {
        return Check::Fail(format!("expired at {}", unix_time::iso8601(validity.exp)));
    }
    let not_before = validity
        .nbf
        .map(unix_time::iso8601)
        .unwrap_or_else(|| "—".into());
    Check::Ok(format!(
        "now within nbf..exp ({not_before}..{})",
        unix_time::iso8601(validity.exp)
    ))
}

// `issuer` is the issuer of the statement, which must have signed the status list too.
fn check_status(
    pointer: &StatusListPointer,
    issuer: &DID,
    now: u64,
    context: &mut VerifyContext,
) -> Result<Check, TrustError> {
    let list = load_status_list(pointer.uri(), issuer, now, context)?;
    let bits = list.bits();
    let idx = pointer.idx();
    Ok(match list.value_at(idx)? {
        StatusValue::Valid => Check::Ok(format!("valid (idx={idx}, bits={bits})")),
        StatusValue::Revoked => Check::Fail(format!("revoked (idx={idx}, bits={bits})")),
        StatusValue::Suspended => Check::Fail(format!("suspended (idx={idx}, bits={bits})")),
        StatusValue::Reserved(n) => Check::Fail(format!("reserved={n} (idx={idx}, bits={bits})")),
    })
}

fn load_issuer_doc<'a>(
    issuer: &DID,
    cache: &'a mut HashMap<DID, DIDDoc>,
) -> Result<&'a DIDDoc, TrustError> {
    if !cache.contains_key(issuer) {
        // The issuer's DID document supplies the key the trust statement is
        // checked against, so its log must pass hash-chain and proof checks.
        let log = PersistedDIDLog::load(DIDLogSource::Did(issuer.clone()))
            .map_err(|source| TrustError::IssuerResolution {
                issuer: Box::new(issuer.clone()),
                source: Box::new(source),
            })?
            .log;
        cache.insert(issuer.clone(), active_issuer_doc(issuer, &log)?);
    }
    // Inserted above if it was missing.
    Ok(cache.get(issuer).expect("the issuer is cached"))
}

// The document of a deactivated DID may still list keys, so it is not used.
fn active_issuer_doc(issuer: &DID, log: &DIDLog) -> Result<DIDDoc, TrustError> {
    if log.is_deactivated() {
        return Err(TrustError::IssuerDeactivated(Box::new(issuer.clone())));
    }
    log.did_doc()?
        .ok_or_else(|| TrustError::IssuerLogEmpty(Box::new(issuer.clone())))
}

#[derive(Debug, thiserror::Error)]
pub enum IssuerKeyError {
    #[error("no verification method with id '{0}' in assertionMethod")]
    MethodMissing(Box<VerificationMethodId>),
    #[error("cannot read the key of verification method '{kid}': {source}")]
    Key {
        kid: Box<VerificationMethodId>,
        #[source]
        source: JwsVerifyError,
    },
    #[error("expected ES256 key, got {0}")]
    NotEs256(&'static str),
}

fn find_verifying_key(
    doc: &DIDDoc,
    kid: &VerificationMethodId,
) -> Result<VerifyingKey, IssuerKeyError> {
    let method = doc
        .method_for(VerificationRelationship::AssertionMethod, &kid.to_string())
        .ok_or_else(|| IssuerKeyError::MethodMissing(Box::new(kid.clone())))?;
    let key = VerifyingKey::try_from(method).map_err(|source| IssuerKeyError::Key {
        kid: Box::new(kid.clone()),
        source,
    })?;
    if key.alg() != ALG_ES256 {
        return Err(IssuerKeyError::NotEs256(key.alg()));
    }
    Ok(key)
}

fn load_status_list<'a>(
    url: &str,
    issuer: &DID,
    now: u64,
    context: &'a mut VerifyContext,
) -> Result<&'a StatusList, TrustError> {
    let key = (issuer.clone(), url.to_string());
    if !context.status_lists.contains_key(&key) {
        let text = match http::fetch_text(&context.http_client, url)? {
            FetchOutcome::Ok(t) => t,
            FetchOutcome::NotFound => {
                return Err(TrustError::StatusListMalformed {
                    url: url.to_string(),
                    reason: "registry returned 404".into(),
                });
            }
        };
        let list = parse_and_verify_status_list(url, text.trim(), issuer, now, context)?;
        context.status_lists.insert(key.clone(), list);
    }
    Ok(context.status_lists.get(&key).expect("just inserted"))
}

fn parse_and_verify_status_list(
    url: &str,
    jwt: &str,
    issuer: &DID,
    now: u64,
    context: &mut VerifyContext,
) -> Result<StatusList, TrustError> {
    let CompactJws {
        header,
        payload,
        signing_input,
        signature,
        ..
    } = CompactJws::from_str(jwt).map_err(|source| TrustError::StatusListJws {
        url: url.to_string(),
        source,
    })?;

    let typ = header
        .get("typ")
        .and_then(Value::as_str)
        .unwrap_or("(missing)");
    if typ != STATUSLIST_JWT_TYP {
        return Err(TrustError::StatusListMalformed {
            url: url.to_string(),
            reason: format!("unexpected typ '{typ}' (expected {STATUSLIST_JWT_TYP})"),
        });
    }

    let alg = header
        .get("alg")
        .and_then(Value::as_str)
        .unwrap_or("(missing)");
    if alg != ALG_ES256 {
        return Err(TrustError::StatusListMalformed {
            url: url.to_string(),
            reason: format!("unsupported alg '{alg}' (expected ES256)"),
        });
    }
    let kid = header.get("kid").and_then(Value::as_str).ok_or_else(|| {
        TrustError::StatusListMalformed {
            url: url.to_string(),
            reason: "missing 'kid' in header".into(),
        }
    })?;
    let kid = VerificationMethodId::from_str(kid).map_err(|source| TrustError::StatusListKid {
        url: url.to_string(),
        kid: kid.to_string(),
        source,
    })?;
    if kid.did != *issuer {
        return Err(TrustError::StatusListMalformed {
            url: url.to_string(),
            reason: format!(
                "kid's DID '{}' does not match expected issuer '{issuer}'",
                kid.did
            ),
        });
    }

    // Verify signature.
    let doc = load_issuer_doc(&kid.did, &mut context.issuer_docs)?;
    let verifying_key =
        find_verifying_key(doc, &kid).map_err(|source| TrustError::StatusListIssuerKey {
            url: url.to_string(),
            source,
        })?;
    verifying_key
        .verify(signing_input.as_bytes(), &signature)
        .map_err(|_| TrustError::StatusListSignatureInvalid)?;

    check_status_list_claims(url, &payload, now)?;

    // Decode + decompress + bit-width validate via core. Errors propagate as
    // TrustError::StatusList(StatusListError) through `?`.
    let inner = payload
        .get("status_list")
        .ok_or_else(|| TrustError::StatusListMalformed {
            url: url.to_string(),
            reason: "payload is missing the `status_list` member".to_string(),
        })?;
    Ok(StatusList::try_from(inner)?)
}

// The signature alone would let a registry hide a revocation by serving an outdated list, or
// another list of the same issuer.
fn check_status_list_claims(
    url: &str,
    payload: &Map<String, Value>,
    now: u64,
) -> Result<(), TrustError> {
    let not_usable = |reason: String| TrustError::StatusListNotUsable {
        url: url.to_string(),
        reason,
    };

    let sub = payload
        .get("sub")
        .and_then(Value::as_str)
        .ok_or_else(|| not_usable("missing 'sub' in payload".into()))?;
    if sub != url {
        return Err(not_usable(format!("it was issued for '{sub}'")));
    }
    let expires = payload
        .get("exp")
        .and_then(Value::as_u64)
        .ok_or_else(|| not_usable("missing or non-numeric 'exp' in payload".into()))?;
    if now >= expires {
        return Err(not_usable(format!(
            "expired at {}",
            unix_time::iso8601(expires)
        )));
    }
    if let Some(not_before) = payload.get("nbf") {
        let not_before = not_before
            .as_u64()
            .ok_or_else(|| not_usable("non-numeric 'nbf' in payload".into()))?;
        if now < not_before {
            return Err(not_usable(format!(
                "not valid before {}",
                unix_time::iso8601(not_before)
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::test_support::{
        ISSUER, NOW, did, log_line, signed_jwt, signed_statement, statement, status_list_header,
        status_list_payload, trusted_issuer,
    };
    use super::*;
    use crate::crypto::generate_ecdsa_key_pair;
    use serde_json::json;

    fn window(not_before: Option<u64>, expires: u64) -> ValidityPeriod {
        ValidityPeriod {
            iat: 0,
            nbf: not_before,
            exp: expires,
        }
    }

    #[test]
    fn check_freshness_within_window() {
        assert!(check_freshness(&window(Some(1000), 2000), 1500).passed());
    }

    #[test]
    fn check_freshness_without_nbf() {
        assert!(check_freshness(&window(None, 2000), 1500).passed());
    }

    #[test]
    fn check_freshness_before_nbf() {
        let check = check_freshness(&window(Some(1000), 2000), 500);
        assert!(matches!(check, Check::Fail(_)));
    }

    #[test]
    fn check_freshness_after_exp() {
        let check = check_freshness(&window(Some(1000), 2000), 3000);
        assert!(matches!(check, Check::Fail(_)));
    }

    #[test]
    fn issuer_is_taken_from_the_kid() {
        let statement = statement(json!({}));
        assert!(check_issuer(&statement.envelope, &did(ISSUER)).passed());
        assert!(matches!(
            check_issuer(
                &statement.envelope,
                &did("did:webvh:Qmotherxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:trust.example.com")
            ),
            Check::Fail(_)
        ));
    }

    #[test]
    fn authentication_key_of_the_issuer_is_not_accepted() {
        let (_key, context) = trusted_issuer();
        let document = &context.issuer_docs[&did(ISSUER)];
        let kid = format!("{ISSUER}#auth-key-01").parse().unwrap();

        assert!(
            document
                .verification_method_by_id(&format!("{ISSUER}#auth-key-01"))
                .is_some()
        );
        assert!(matches!(
            find_verifying_key(document, &kid),
            Err(IssuerKeyError::MethodMissing(_))
        ));
    }

    #[test]
    fn deactivated_issuer_is_rejected_even_if_its_document_lists_keys() {
        let (_key, context) = trusted_issuer();
        let document = Value::from(context.issuer_docs[&did(ISSUER)].clone());
        let log_with = |parameters: Value| {
            let mut entry: Value =
                serde_json::from_str(&log_line("1-QmGenesis", parameters)).unwrap();
            entry["state"] = document.clone();
            DIDLog::from_str(&entry.to_string()).unwrap()
        };

        assert!(active_issuer_doc(&did(ISSUER), &log_with(json!({}))).is_ok());
        assert!(matches!(
            active_issuer_doc(&did(ISSUER), &log_with(json!({ "deactivated": true }))),
            Err(TrustError::IssuerDeactivated(_))
        ));
    }

    #[test]
    fn signature_of_a_wrong_length_fails_the_check() {
        let (_key, mut context) = trusted_issuer();
        let check = verify_signature(&statement(json!({})).envelope, &mut context).unwrap();
        assert_eq!(
            check.message(),
            "signature bytes are not a valid ES256 signature"
        );
        assert!(!check.passed());
    }

    #[test]
    fn statement_signed_with_a_key_the_issuer_does_not_declare_fails_the_check() {
        let (key, mut context) = trusted_issuer();
        let mut statement = signed_statement("https://status.example.com", &key);
        statement.envelope.kid.fragment = "assert-key-02".into();

        let check = verify_signature(&statement.envelope, &mut context).unwrap();

        assert!(matches!(check, Check::Fail(_)), "{check:?}");
    }

    #[test]
    fn status_list_signed_by_another_key_is_rejected() {
        let (_key, mut context) = trusted_issuer();
        let jwt = signed_jwt(
            &status_list_header(),
            &status_list_payload("url", StatusValue::Valid),
            &generate_ecdsa_key_pair().0,
        );
        assert!(matches!(
            parse_and_verify_status_list("url", &jwt, &did(ISSUER), NOW, &mut context),
            Err(TrustError::StatusListSignatureInvalid)
        ));
    }

    #[test]
    fn status_list_with_an_unacceptable_header_is_rejected() {
        let (key, mut context) = trusted_issuer();
        for (field, value) in [
            ("typ", Value::Null),
            ("typ", json!("JWT")),
            ("alg", json!("none")),
            ("alg", json!("EdDSA")),
            ("kid", Value::Null),
            (
                "kid",
                json!(
                    "did:webvh:Qmotherxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:trust.example.com#assert-key-01"
                ),
            ),
        ] {
            let mut header = status_list_header();
            header[field] = value;
            let jwt = signed_jwt(
                &header,
                &status_list_payload("url", StatusValue::Valid),
                &key,
            );
            let result = parse_and_verify_status_list("url", &jwt, &did(ISSUER), NOW, &mut context);
            assert!(
                matches!(result, Err(TrustError::StatusListMalformed { .. })),
                "{header}"
            );
        }
    }

    #[test]
    fn status_list_signed_with_an_undeclared_key_id_is_rejected() {
        let (key, mut context) = trusted_issuer();
        let mut header = status_list_header();
        header["kid"] = json!(
            "did:webvh:Qmissuerxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:trust.example.com#assert-key-02"
        );
        let jwt = signed_jwt(
            &header,
            &status_list_payload("url", StatusValue::Valid),
            &key,
        );
        assert!(matches!(
            parse_and_verify_status_list("url", &jwt, &did(ISSUER), NOW, &mut context),
            Err(TrustError::StatusListIssuerKey { .. })
        ));
    }

    #[test]
    fn signed_status_list_without_the_list_is_rejected() {
        let (key, mut context) = trusted_issuer();
        let mut payload = status_list_payload("url", StatusValue::Valid);
        payload.as_object_mut().unwrap().remove("status_list");
        let jwt = signed_jwt(&status_list_header(), &payload, &key);
        assert!(matches!(
            parse_and_verify_status_list("url", &jwt, &did(ISSUER), NOW, &mut context),
            Err(TrustError::StatusListMalformed { .. })
        ));
    }

    #[test]
    fn outdated_or_swapped_status_list_is_rejected() {
        let (key, mut context) = trusted_issuer();
        for (claim, value) in [
            ("sub", Value::Null),
            ("sub", json!("https://status.example.com/another-list.jwt")),
            ("exp", Value::Null),
            ("exp", json!(NOW)),
            ("nbf", json!(NOW + 1)),
            ("nbf", json!("soon")),
        ] {
            let mut payload = status_list_payload("url", StatusValue::Valid);
            payload[claim] = value;
            let jwt = signed_jwt(&status_list_header(), &payload, &key);
            let result = parse_and_verify_status_list("url", &jwt, &did(ISSUER), NOW, &mut context);
            assert!(
                matches!(result, Err(TrustError::StatusListNotUsable { .. })),
                "{payload}"
            );
        }
    }
}
