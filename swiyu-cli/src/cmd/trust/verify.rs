use std::collections::HashMap;
use std::str::FromStr;

use serde_json::Value;
use swiyu_core::key_id::VerificationMethodId;

use swiyu_core::did::DID;
use swiyu_core::diddoc::DIDDoc;
use swiyu_core::jws::{ALG_ES256, CompactJws, JwsVerifyError, VerifyingKey};
use swiyu_core::statuslist::{StatusList, StatusValue};
use swiyu_core::truststatement::IdentityTrustStatement;

use crate::cmd::didlog::{DIDLogSource, PersistedDIDLog};
use crate::cmd::http::{FetchOutcome, fetch_text};
use crate::keystore::{DIDTarget, KeyStore};
use crate::unix_time;

use super::TrustError;

pub use super::TrustError as VerifyError;

pub struct VerifyArgs {
    pub did: DIDTarget,
    pub trust_registry_url: Option<String>,
    pub trust_issuer: Option<DID>,
}

#[derive(Debug)]
pub enum VerifyOutcome {
    Trusted,
    Untrusted,
}

pub fn cmd_verify(store: &KeyStore, args: VerifyArgs) -> Result<VerifyOutcome, VerifyError> {
    let base_url = args
        .trust_registry_url
        .ok_or(TrustError::TrustRegistryUrlMissing)?;
    let expected_issuer = args.trust_issuer.ok_or(TrustError::TrustIssuerMissing)?;
    let did = store.resolve_did(&args.did)?;

    let jwts = super::fetch_statements(&base_url, &did)?;

    if jwts.is_empty() {
        print_header(&did, &expected_issuer);
        println!();
        println!("Verdict: 0 trusted statements out of 0 — entity is untrusted.");
        return Ok(VerifyOutcome::Untrusted);
    }

    let statements = super::parse_statements(&jwts)?;

    let mut ctx = VerifyContext::new(expected_issuer, did);
    let now = unix_time::now();

    let mut reports = Vec::with_capacity(statements.len());
    for statement in &statements {
        reports.push(verify_one(statement, now, &mut ctx)?);
    }

    print_header(&ctx.subject, &ctx.expected_issuer);
    for (i, r) in reports.iter().enumerate() {
        println!();
        print_report(i + 1, r);
    }
    println!();
    let trusted_count = reports.iter().filter(|r| r.verdict).count();
    let total = reports.len();
    if trusted_count > 0 {
        println!(
            "Verdict: {trusted_count} trusted statement{} out of {total} — entity is trusted.",
            if trusted_count == 1 { "" } else { "s" }
        );
        Ok(VerifyOutcome::Trusted)
    } else {
        println!("Verdict: 0 trusted statements out of {total} — entity is untrusted.");
        Ok(VerifyOutcome::Untrusted)
    }
}

// ── Verification ─────────────────────────────────────────────────────────────

/// Per-invocation state threaded through the verification chain.
///
/// Holds the expected SWIYU trust statement issuer and the DID being verified,
/// plus two caches so a single command run performs at most one fetch per
/// unique issuer DID and one per unique status-list URL, regardless of how many
/// statements reference them.
struct VerifyContext {
    /// The SWIYU trust statement issuer (from `--trust-issuer` /
    /// `SWIYU_TRUST_ISSUER_DID`). The DID in every statement's `kid` must equal
    /// this, and the status list a statement points to must be signed by it.
    expected_issuer: DID,
    /// The DID being verified; every statement's `sub` must equal it.
    subject: DID,
    /// Cache of issuer DID documents, keyed by DID. Populated on first reference;
    /// re-used for both the trust-statement signature check and the status-list signature
    /// check (which both resolve their `kid` against the issuer DID's verification methods).
    issuer_docs: HashMap<DID, DIDDoc>,
    /// Cache of decoded, signature-verified status lists, keyed by URL. Parsing
    /// (decompression, slot-width validation) is done by `StatusList::try_from`;
    /// signature verification is done locally before insertion.
    status_lists: HashMap<String, StatusList>,
}

impl VerifyContext {
    fn new(expected_issuer: DID, subject: DID) -> Self {
        Self {
            expected_issuer,
            subject,
            issuer_docs: HashMap::new(),
            status_lists: HashMap::new(),
        }
    }
}

#[derive(Debug)]
struct Report<'s> {
    statement: &'s IdentityTrustStatement,
    issuer_check: Check,
    subject_check: Check,
    signature_check: Check,
    freshness_check: Check,
    status_check: Check,
    verdict: bool,
}

#[derive(Debug)]
enum Check {
    Ok(String),
    Fail(String),
    Skip(String),
}

impl Check {
    fn passed(&self) -> bool {
        matches!(self, Check::Ok(_))
    }

    fn marker(&self) -> &'static str {
        match self {
            Check::Ok(_) => "[ok]  ",
            Check::Fail(_) => "[fail]",
            Check::Skip(_) => "[skip]",
        }
    }

    fn message(&self) -> &str {
        match self {
            Check::Ok(s) | Check::Fail(s) | Check::Skip(s) => s,
        }
    }
}

fn verify_one<'s>(
    statement: &'s IdentityTrustStatement,
    now: u64,
    ctx: &mut VerifyContext,
) -> Result<Report<'s>, VerifyError> {
    let issuer_check = check_issuer(statement, &ctx.expected_issuer);
    let subject_check = check_subject(statement, &ctx.subject);

    // The issuer's key is only fetched for an issuer that is trusted anyway.
    let signature_check = if issuer_check.passed() {
        verify_signature(statement, ctx)?
    } else {
        Check::Skip("(issuer mismatch)".into())
    };

    let freshness_check = check_freshness(statement, now);

    // The status list is only meaningful if the signature is trusted.
    let status_check = if signature_check.passed() {
        check_status(statement, ctx)?
    } else {
        Check::Skip("(would only matter if signature were trusted)".into())
    };

    let verdict = issuer_check.passed()
        && subject_check.passed()
        && signature_check.passed()
        && freshness_check.passed()
        && status_check.passed();

    Ok(Report {
        statement,
        issuer_check,
        subject_check,
        signature_check,
        freshness_check,
        status_check,
        verdict,
    })
}

fn check_issuer(statement: &IdentityTrustStatement, expected_issuer: &DID) -> Check {
    if statement.issuer() == expected_issuer {
        Check::Ok("matches expected issuer".into())
    } else {
        Check::Fail(format!(
            "{} (does not match expected issuer)",
            statement.issuer()
        ))
    }
}

fn check_subject(statement: &IdentityTrustStatement, subject: &DID) -> Check {
    if statement.sub == *subject {
        Check::Ok("matches the verified DID".into())
    } else {
        Check::Fail(format!("{} (not the verified DID)", statement.sub))
    }
}

fn verify_signature(
    statement: &IdentityTrustStatement,
    ctx: &mut VerifyContext,
) -> Result<Check, VerifyError> {
    // Parsing guarantees ES256 and a kid of the form `<issuer DID>#<key id>`.
    let doc = load_issuer_doc(statement.issuer(), &mut ctx.issuer_docs)?;
    let key = match find_verifying_key(doc, &statement.kid) {
        Ok(key) => key,
        Err(error) => return Ok(Check::Fail(error.to_string())),
    };

    match key.verify(statement.signing_input.as_bytes(), &statement.signature) {
        Ok(()) => Ok(Check::Ok(format!("valid (kid: {})", statement.kid))),
        Err(JwsVerifyError::InvalidSignatureLength { .. }) => Ok(Check::Fail(
            "signature bytes are not a valid ES256 signature".into(),
        )),
        Err(_) => Ok(Check::Fail("signature does not verify".into())),
    }
}

fn check_freshness(statement: &IdentityTrustStatement, now: u64) -> Check {
    if let Some(not_before) = statement.nbf
        && now < not_before
    {
        return Check::Fail(format!(
            "now < nbf ({} < {})",
            unix_time::iso8601(now),
            unix_time::iso8601(not_before)
        ));
    }
    if now >= statement.exp {
        return Check::Fail(format!("expired at {}", unix_time::iso8601(statement.exp)));
    }
    let not_before = statement
        .nbf
        .map(unix_time::iso8601)
        .unwrap_or_else(|| "—".into());
    Check::Ok(format!(
        "now within nbf..exp ({not_before}..{})",
        unix_time::iso8601(statement.exp)
    ))
}

fn check_status(
    statement: &IdentityTrustStatement,
    ctx: &mut VerifyContext,
) -> Result<Check, VerifyError> {
    let pointer = &statement.status;
    let list = load_status_list(pointer.uri(), ctx)?;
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
) -> Result<&'a DIDDoc, VerifyError> {
    if !cache.contains_key(issuer) {
        // The issuer's DID document supplies the key the trust statement is
        // checked against, so its log must pass hash-chain and proof checks.
        let log = PersistedDIDLog::load(DIDLogSource::Did(issuer.clone()))
            .map_err(|source| VerifyError::IssuerResolution {
                issuer: Box::new(issuer.clone()),
                source: Box::new(source),
            })?
            .log;
        let doc = log
            .did_doc()?
            .ok_or_else(|| VerifyError::IssuerLogEmpty(Box::new(issuer.clone())))?;
        cache.insert(issuer.clone(), doc);
    }
    // Inserted above if it was missing.
    Ok(cache.get(issuer).expect("the issuer is cached"))
}

#[derive(Debug, thiserror::Error)]
enum IssuerKeyError {
    #[error("no verification method with id '{0}'")]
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
        .verification_method_by_id(&kid.to_string())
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
    ctx: &'a mut VerifyContext,
) -> Result<&'a StatusList, VerifyError> {
    if !ctx.status_lists.contains_key(url) {
        let text = match fetch_text(url)? {
            FetchOutcome::Ok(t) => t,
            FetchOutcome::NotFound => {
                return Err(VerifyError::StatusListMalformed {
                    url: url.to_string(),
                    reason: "registry returned 404".into(),
                });
            }
        };
        let list = parse_and_verify_status_list(url, text.trim(), ctx)?;
        ctx.status_lists.insert(url.to_string(), list);
    }
    Ok(ctx.status_lists.get(url).expect("just inserted"))
}

fn parse_and_verify_status_list(
    url: &str,
    jwt: &str,
    ctx: &mut VerifyContext,
) -> Result<StatusList, VerifyError> {
    let CompactJws {
        header,
        payload,
        signing_input,
        signature,
    } = CompactJws::from_str(jwt).map_err(|error| VerifyError::StatusListMalformed {
        url: url.to_string(),
        reason: error.to_string(),
    })?;

    // The status list must be signed by the statement's issuer. A status list
    // is only checked for a statement whose issuer is the expected one.
    let alg = header
        .get("alg")
        .and_then(Value::as_str)
        .unwrap_or("(missing)");
    if alg != ALG_ES256 {
        return Err(VerifyError::StatusListMalformed {
            url: url.to_string(),
            reason: format!("unsupported alg '{alg}' (expected ES256)"),
        });
    }
    let kid = header.get("kid").and_then(Value::as_str).ok_or_else(|| {
        VerifyError::StatusListMalformed {
            url: url.to_string(),
            reason: "missing 'kid' in header".into(),
        }
    })?;
    let kid =
        VerificationMethodId::from_str(kid).map_err(|error| VerifyError::StatusListMalformed {
            url: url.to_string(),
            reason: format!("kid '{kid}' is invalid: {error}"),
        })?;
    if kid.did != ctx.expected_issuer {
        return Err(VerifyError::StatusListMalformed {
            url: url.to_string(),
            reason: format!(
                "kid's DID '{}' does not match expected issuer '{}'",
                kid.did, ctx.expected_issuer
            ),
        });
    }

    // Verify signature.
    let doc = load_issuer_doc(&kid.did, &mut ctx.issuer_docs)?;
    let vk = find_verifying_key(doc, &kid).map_err(|error| VerifyError::StatusListMalformed {
        url: url.to_string(),
        reason: format!("issuer key resolution: {error}"),
    })?;
    vk.verify(signing_input.as_bytes(), &signature)
        .map_err(|_| VerifyError::StatusListSignatureInvalid)?;

    // Decode + decompress + bit-width validate via core. Errors propagate as
    // TrustError::StatusList(StatusListError) through `?`.
    let inner = payload
        .get("status_list")
        .ok_or_else(|| VerifyError::StatusListMalformed {
            url: url.to_string(),
            reason: "payload is missing the `status_list` member".to_string(),
        })?;
    Ok(StatusList::try_from(inner)?)
}

// ── Output ───────────────────────────────────────────────────────────────────

fn print_header(did: &DID, expected_issuer: &DID) {
    println!("Trust statements for {did}");
    println!("Expected issuer:    {expected_issuer}");
}

fn print_report(n: usize, r: &Report<'_>) {
    let statement = r.statement;
    println!(
        "#{n}  identity trust statement ({})",
        statement.profile_version
    );
    println!(
        "  iat (issued at):    {}",
        unix_time::iso8601(statement.iat)
    );
    print_check("issuer:", &r.issuer_check);
    print_check("subject:", &r.subject_check);
    print_check("signature:", &r.signature_check);
    print_check("freshness:", &r.freshness_check);
    print_check("status:", &r.status_check);
    println!("  entity name:        {}", statement.entity_name);
    for (language_tag, name) in &statement.entity_name_localized {
        println!("                      {language_tag}: {name}");
    }
    println!(
        "  state actor:        {}",
        if statement.is_state_actor {
            "yes"
        } else {
            "no"
        }
    );
    println!(
        "  verdict:            {}  {}",
        if r.verdict { "[ok]  " } else { "[fail]" },
        if r.verdict { "trusted" } else { "untrusted" }
    );
}

fn print_check(label: &str, check: &Check) {
    println!("  {label:<19} {} {}", check.marker(), check.message());
}

#[cfg(test)]
mod tests {
    use super::super::build_identity_statement_jwt;
    use super::*;
    use serde_json::json;

    // Bitstring slot-reading is exhaustively covered by `swiyu_core::statuslist`'s
    // unit tests; we don't duplicate that surface here.

    const SUBJECT: &str = "did:webvh:QmSubject:actor.example.com";
    const ISSUER: &str = "did:webvh:QmIssuer:trust.example.com";

    fn did(text: &str) -> DID {
        DID::from_str(text).unwrap()
    }

    fn statement(payload_overrides: serde_json::Value) -> IdentityTrustStatement {
        build_identity_statement_jwt(SUBJECT, payload_overrides)
            .parse()
            .unwrap()
    }

    fn window(not_before: Option<u64>, expires: u64) -> IdentityTrustStatement {
        let mut overrides = json!({ "exp": expires });
        if let Some(not_before) = not_before {
            overrides["nbf"] = json!(not_before);
        }
        statement(overrides)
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
        assert!(check_issuer(&statement, &did(ISSUER)).passed());
        assert!(matches!(
            check_issuer(&statement, &did("did:webvh:QmOther:trust.example.com")),
            Check::Fail(_)
        ));
    }

    #[test]
    fn statement_about_another_did_fails_the_subject_check() {
        let statement = statement(json!({}));
        assert!(check_subject(&statement, &did(SUBJECT)).passed());
        assert!(matches!(
            check_subject(&statement, &did("did:webvh:QmOther:actor.example.com")),
            Check::Fail(_)
        ));
    }

    // With a foreign issuer, no network access happens: the signature and
    // status checks are skipped, so the context's caches stay empty.
    #[test]
    fn foreign_issuer_is_untrusted_without_fetching_anything() {
        let statement = statement(json!({ "exp": 4_000_000_000u64 }));
        let mut ctx = VerifyContext::new(did("did:webvh:QmOther:trust.example.com"), did(SUBJECT));
        let report = verify_one(&statement, 1_800_000_000, &mut ctx).unwrap();

        assert!(!report.verdict);
        assert!(matches!(report.signature_check, Check::Skip(_)));
        assert!(matches!(report.status_check, Check::Skip(_)));
        assert!(report.freshness_check.passed());
        assert!(ctx.issuer_docs.is_empty());
        assert!(ctx.status_lists.is_empty());
    }
}
