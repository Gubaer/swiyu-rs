// The checks a statement of the trust registry goes through, whatever its type: its issuer, its
// signature, its validity period and, if it has one, its status list.

use std::collections::HashMap;

use reqwest::blocking::Client;
use swiyu_core::did::DID;
use swiyu_core::didlog::{DocumentError, IssuerSignatureError, VerifiedDIDLog};
use swiyu_core::statuslist::{
    StatusListJwtError, StatusListPointer, StatusValue, VerifiedStatusList,
};
use swiyu_core::truststatement::{StatementEnvelope, ValidityError, ValidityPeriod};

use crate::cmd::didlog::{DIDLogSource, PersistedDIDLog};
use crate::cmd::http::{self, FetchOutcome};
use crate::unix_time;

use super::TrustError;

// Caches make a run fetch each issuer DID and each status-list URL at most once,
// however many statements reference them.
pub(crate) struct VerifyContext {
    // Fetches the status lists.
    http_client: Client,
    // Holds only logs of active DIDs.
    pub(crate) issuer_logs: HashMap<DID, VerifiedDIDLog>,
    // By issuer and URL.
    pub(crate) status_lists: HashMap<(DID, String), VerifiedStatusList>,
}

impl VerifyContext {
    pub(crate) fn new(http_client: Client) -> Self {
        Self {
            http_client,
            issuer_logs: HashMap::new(),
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
        freshness: check_freshness(&envelope.validity(), now),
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
    let issuer = load_issuer_log(envelope.issuer(), &mut context.issuer_logs)?;
    Ok(match envelope.verify_signature(issuer) {
        Ok(()) => Check::Ok(format!("valid (kid: {})", envelope.kid())),
        Err(error) => Check::Fail(error.to_string()),
    })
}

fn check_freshness(validity: &ValidityPeriod, now: u64) -> Check {
    match validity.check(now) {
        Ok(()) => {}
        Err(ValidityError::NotYetValid(not_before)) => {
            return Check::Fail(format!(
                "now < nbf ({} < {})",
                unix_time::iso8601(now),
                unix_time::iso8601(not_before)
            ));
        }
        Err(ValidityError::Expired(expires)) => {
            return Check::Fail(format!("expired at {}", unix_time::iso8601(expires)));
        }
        Err(error) => return Check::Fail(error.to_string()),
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
    let bits = list.list().bits();
    let idx = pointer.idx();
    let status = list
        .status_of(pointer, now)
        .map_err(|error| status_list_error(pointer.uri(), error))?;
    Ok(match status {
        StatusValue::Valid => Check::Ok(format!("valid (idx={idx}, bits={bits})")),
        StatusValue::Revoked => Check::Fail(format!("revoked (idx={idx}, bits={bits})")),
        StatusValue::Suspended => Check::Fail(format!("suspended (idx={idx}, bits={bits})")),
        StatusValue::Reserved(n) => Check::Fail(format!("reserved={n} (idx={idx}, bits={bits})")),
    })
}

fn load_issuer_log<'a>(
    issuer: &DID,
    cache: &'a mut HashMap<DID, VerifiedDIDLog>,
) -> Result<&'a VerifiedDIDLog, TrustError> {
    if !cache.contains_key(issuer) {
        let log = PersistedDIDLog::load_verified(DIDLogSource::Did(issuer.clone())).map_err(
            |source| TrustError::IssuerResolution {
                issuer: Box::new(issuer.clone()),
                source: Box::new(source),
            },
        )?;
        check_issuer_document(&log)?;
        cache.insert(issuer.clone(), log);
    }
    // Inserted above if it was missing.
    Ok(cache.get(issuer).expect("the issuer is cached"))
}

// An issuer without usable keys is an error, not a failed check of the statement.
fn check_issuer_document(log: &VerifiedDIDLog) -> Result<(), TrustError> {
    match log.did_doc() {
        Ok(_) => Ok(()),
        Err(DocumentError::Deactivated(_)) => {
            Err(TrustError::IssuerDeactivated(Box::new(log.did().clone())))
        }
        Err(error) => Err(TrustError::IssuerDocument(error)),
    }
}

fn load_status_list<'a>(
    url: &str,
    issuer: &DID,
    now: u64,
    context: &'a mut VerifyContext,
) -> Result<&'a VerifiedStatusList, TrustError> {
    let key = (issuer.clone(), url.to_string());
    if !context.status_lists.contains_key(&key) {
        let jwt = match http::fetch_text(&context.http_client, url)? {
            FetchOutcome::Ok(text) => text,
            FetchOutcome::NotFound => {
                return Err(TrustError::StatusListMissing {
                    url: url.to_string(),
                });
            }
        };
        let issuer_log = load_issuer_log(issuer, &mut context.issuer_logs)?;
        let list = VerifiedStatusList::from_jwt(&jwt, url, issuer_log, now)
            .map_err(|error| status_list_error(url, error))?;
        context.status_lists.insert(key.clone(), list);
    }
    Ok(context.status_lists.get(&key).expect("just inserted"))
}

fn status_list_error(url: &str, error: StatusListJwtError) -> TrustError {
    let url = url.to_string();
    let reason = match error {
        StatusListJwtError::List(source) => return TrustError::StatusList(source),
        StatusListJwtError::Signature(
            IssuerSignatureError::MalformedSignature | IssuerSignatureError::SignatureMismatch,
        ) => return TrustError::StatusListSignatureInvalid,
        StatusListJwtError::Signature(
            source @ (IssuerSignatureError::KeyNotFound(_)
            | IssuerSignatureError::InvalidKey { .. }
            | IssuerSignatureError::UnsupportedKey(_)),
        ) => return TrustError::StatusListIssuerKey { url, source },
        StatusListJwtError::UrlMismatch(actual) => format!("it was issued for '{actual}'"),
        StatusListJwtError::InvalidClaim(reason) => reason.to_string(),
        StatusListJwtError::Validity(ValidityError::Expired(expires)) => {
            format!("expired at {}", unix_time::iso8601(expires))
        }
        StatusListJwtError::Validity(ValidityError::NotYetValid(not_before)) => {
            format!("not valid before {}", unix_time::iso8601(not_before))
        }
        source => return TrustError::StatusListMalformed { url, source },
    };
    TrustError::StatusListNotUsable { url, reason }
}

#[cfg(test)]
mod tests {
    use super::super::test_support::{
        ISSUER, NOW, OTHER_ISSUER, SUBJECT, build_identity_statement_jwt, did, issuer_update_key,
        signed_jwt, signed_statement, statement, status_list_header, status_list_payload,
        trusted_issuer,
    };
    use super::*;
    use crate::crypto::generate_ecdsa_key_pair;
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use p256::ecdsa::SigningKey;
    use serde_json::{Value, json};
    use swiyu_core::truststatement::{IDENTITY_TRUST_STATEMENT_TYP, IdentityTrustStatement};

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
        assert!(check_issuer(statement.envelope(), &did(ISSUER)).passed());
        assert!(matches!(
            check_issuer(statement.envelope(), &did(OTHER_ISSUER)),
            Check::Fail(_)
        ));
    }

    #[test]
    fn deactivated_issuer_is_rejected() {
        let (_key, context) = trusted_issuer();
        let mut log = context.issuer_logs[&did(ISSUER)].clone();
        assert!(check_issuer_document(&log).is_ok());

        log.deactivate(&issuer_update_key()).unwrap();
        assert!(matches!(
            check_issuer_document(&log),
            Err(TrustError::IssuerDeactivated(_))
        ));
    }

    #[test]
    fn signature_of_a_wrong_length_fails_the_check() {
        let (_key, mut context) = trusted_issuer();
        let jwt = build_identity_statement_jwt(SUBJECT, json!({}));
        let (signing_input, _signature) = jwt.rsplit_once('.').unwrap();
        let too_short = URL_SAFE_NO_PAD.encode([1; 63]);
        let statement: IdentityTrustStatement =
            format!("{signing_input}.{too_short}").parse().unwrap();
        let check = verify_signature(statement.envelope(), &mut context).unwrap();
        assert_eq!(
            check.message(),
            "signature bytes are not a valid ES256 signature"
        );
        assert!(!check.passed());
    }

    #[test]
    fn statement_signed_with_a_key_the_issuer_does_not_declare_fails_the_check() {
        let (key, mut context) = trusted_issuer();
        let statement = signed_statement("https://status.example.com", &key);
        let (_, payload) = statement
            .envelope()
            .signing_input()
            .split_once('.')
            .unwrap();
        let payload = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
        let header = json!({
            "typ": IDENTITY_TRUST_STATEMENT_TYP,
            "profile_version": "swiss-profile-trust:1.0.0",
            "alg": "ES256",
            "kid": format!("{ISSUER}#assert-key-02"),
        });
        let statement: IdentityTrustStatement =
            signed_jwt(&header, &payload, &key).parse().unwrap();

        let check = verify_signature(statement.envelope(), &mut context).unwrap();

        assert!(matches!(check, Check::Fail(_)), "{check:?}");
    }

    // The message of the error for a status list JWT that is not accepted.
    fn rejection(header: &Value, payload: &Value, key: &SigningKey) -> String {
        let (_key, context) = trusted_issuer();
        let issuer = &context.issuer_logs[&did(ISSUER)];
        let jwt = signed_jwt(header, payload, key);
        let error = VerifiedStatusList::from_jwt(&jwt, "url", issuer, NOW).unwrap_err();
        status_list_error("url", error).to_string()
    }

    #[test]
    fn rejected_status_list_is_explained() {
        let (key, _context) = trusted_issuer();
        let payload = status_list_payload("url", StatusValue::Valid);
        assert_eq!(
            rejection(
                &status_list_header(),
                &payload,
                &generate_ecdsa_key_pair().0
            ),
            "status list signature verification failed"
        );

        for (field, value, message) in [
            (
                "typ",
                Value::Null,
                "status list at 'url' is malformed: unexpected typ '(missing)' \
                 (expected statuslist+jwt)"
                    .to_string(),
            ),
            (
                "alg",
                json!("none"),
                "status list at 'url' is malformed: unsupported alg 'none' (expected ES256)".into(),
            ),
            (
                "kid",
                Value::Null,
                "status list at 'url' is malformed: missing 'kid' in header".into(),
            ),
            (
                "kid",
                json!("key-1"),
                "status list at 'url' is malformed: kid 'key-1' is invalid: ".into(),
            ),
            (
                "kid",
                json!(format!("{OTHER_ISSUER}#assert-key-01")),
                format!(
                    "status list at 'url' is malformed: kid's DID '{OTHER_ISSUER}' \
                     does not match expected issuer '{ISSUER}'"
                ),
            ),
            (
                "kid",
                json!(format!("{ISSUER}#assert-key-02")),
                format!(
                    "status list at 'url': issuer key resolution: no verification method \
                     with id '{ISSUER}#assert-key-02' in assertionMethod"
                ),
            ),
        ] {
            let mut header = status_list_header();
            header[field] = value;
            let actual = rejection(&header, &payload, &key);
            assert!(actual.starts_with(&message), "{actual}");
        }

        for (claim, value, reason) in [
            ("sub", Value::Null, "missing 'sub' in payload"),
            ("sub", json!("other"), "it was issued for 'other'"),
            (
                "exp",
                Value::Null,
                "missing or non-numeric 'exp' in payload",
            ),
            ("exp", json!(NOW), "expired at 2026-09-21T14:13:20Z"),
            (
                "nbf",
                json!(NOW + 1),
                "not valid before 2026-09-21T14:13:21Z",
            ),
            ("nbf", json!("soon"), "non-numeric 'nbf' in payload"),
        ] {
            let mut payload = payload.clone();
            payload[claim] = value;
            assert_eq!(
                rejection(&status_list_header(), &payload, &key),
                format!("status list at 'url' cannot be used: {reason}")
            );
        }

        let mut without_list = payload.clone();
        without_list.as_object_mut().unwrap().remove("status_list");
        assert_eq!(
            rejection(&status_list_header(), &without_list, &key),
            "status list at 'url' is malformed: payload is missing the `status_list` member"
        );
    }
}
