use std::io;
use std::path::PathBuf;
use std::str::FromStr;

use serde_json::Value;
use swiyu_core::key_id::{KeyId, KeyIdError, VerificationMethodId};
use tracing::debug;

use swiyu_core::did::DID;
use swiyu_core::diddoc::{DIDDocError, PublicKeyMultibase, VerificationRelationship};
use swiyu_core::didlog::{DocumentError, VerifiedDIDLog};
use swiyu_core::jws::{CompactJws, CompactJwsError, JwsVerifyError, SUPPORTED_ALGS, VerifyingKey};

use crate::cmd::didlog::{DIDLogSource, LogError, PersistedDIDLog};
use crate::cmd::file::{self, InputError};
use crate::keystore::{DIDTarget, KeyRole, KeyStore, KeyStoreError, UnfinishedState};
use crate::terminal;
use crate::unix_time;

const IAT_SKEW_SECS: u64 = 60;

pub struct VerifyPopArgs {
    pub jwt: Option<String>,
    pub jwt_file: Option<PathBuf>,
    pub did: Option<DIDTarget>,
    pub input: Option<PathBuf>,
    pub nonce: Option<String>,
    pub allow_expired: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum VerifyPopError {
    #[error("provide one of --jwt or --jwt-file")]
    NoJwt,
    #[error("JWT is malformed: {0}")]
    JwtMalformed(String),
    #[error("JWT is malformed: {0}")]
    Jws(#[source] CompactJwsError),
    #[error("invalid public key: {0}")]
    Key(#[source] JwsVerifyError),
    #[error("kid '{kid}' is malformed: {source}")]
    KidMalformed {
        kid: String,
        #[source]
        source: KeyIdError,
    },
    #[error("cannot decode did:key multikey: {0}")]
    Multikey(#[source] DIDDocError),
    #[error("unsupported alg '{0}'; expected EdDSA or ES256")]
    UnsupportedAlg(String),
    #[error("alg '{alg}' does not match key type {key_type}")]
    AlgKeyMismatch { alg: String, key_type: String },
    #[error("signature verification failed")]
    SignatureInvalid,
    #[error("payload.iss '{iss}' does not match expected '{expected}'")]
    IssMismatch { expected: Box<DID>, iss: String },
    #[error(
        "did:key multikey is not present in the latest entry's parameters.updateKeys of '{source_did}'"
    )]
    MultikeyNotInUpdateKeys { source_did: DID },
    #[error(
        "the PoP is signed with a did:key, which does not prove that it belongs to the DID in payload.iss; pass --did or --input"
    )]
    #[expect(clippy::upper_case_acronyms, reason = "DID is written in capitals")]
    DIDLogRequired,
    #[error("JWT expired at {exp_iso} ({delta} ago)")]
    Expired { exp_iso: String, delta: String },
    #[error("JWT has iat in the future ({delta} ahead)")]
    NotYetIssued { delta: String },
    #[error("payload.nonce '{actual}' does not match expected '{expected}'")]
    NonceMismatch { expected: String, actual: String },
    #[error(
        "no verification method with id '{0}' in authentication or assertionMethod of the DID document"
    )]
    VerificationMethodMissing(String),
    #[error(
        "cannot tell the key role from kid '{0}' without the DID document; pass --did or --input"
    )]
    UnknownKeyId(String),
    #[error("DID '{source_did}' does not match kid's DID '{kid_did}'")]
    DidMismatch {
        kid_did: Box<DID>,
        source_did: Box<DID>,
    },
    #[error(
        "the key store cannot tell whether its latest {role} key is still in use, because '{}' holds keys of an interrupted update; pass --did or --input", directory.display()
    )]
    KeyStoreUnfinished { role: KeyRole, directory: PathBuf },
    #[error("no key store entry for '{0}'")]
    NotFound(DID),
    #[error(transparent)]
    Input(#[from] InputError),
    #[error(transparent)]
    DidDoc(#[from] DocumentError),
    #[error(transparent)]
    KeyStore(#[from] KeyStoreError),
    #[error(transparent)]
    Log(#[from] LogError),
}

impl From<JwsVerifyError> for VerifyPopError {
    fn from(error: JwsVerifyError) -> Self {
        match error {
            JwsVerifyError::UnsupportedAlg(alg) => VerifyPopError::UnsupportedAlg(alg),
            JwsVerifyError::AlgKeyMismatch { alg, jwk_alg } => VerifyPopError::AlgKeyMismatch {
                alg,
                key_type: jwk_alg.to_string(),
            },
            JwsVerifyError::MalformedJwk(msg) => VerifyPopError::JwtMalformed(msg),
            JwsVerifyError::MalformedMultikey(source) => VerifyPopError::Multikey(source),
            JwsVerifyError::InvalidSignatureLength { .. } | JwsVerifyError::SignatureMismatch => {
                VerifyPopError::SignatureInvalid
            }
            _ => VerifyPopError::Key(error),
        }
    }
}

pub fn cmd_verify_pop(store: &KeyStore, args: VerifyPopArgs) -> Result<(), VerifyPopError> {
    let jwt_text = match (&args.jwt, &args.jwt_file) {
        (Some(jwt), _) => jwt.trim().to_string(),
        (_, Some(path)) => file::read_input(path)?.trim().to_string(),
        (None, None) => return Err(VerifyPopError::NoJwt),
    };

    let CompactJws {
        header,
        payload,
        signing_input,
        signature: signature_bytes,
        ..
    } = CompactJws::from_str(&jwt_text).map_err(VerifyPopError::Jws)?;

    let alg = header
        .get("alg")
        .and_then(Value::as_str)
        .ok_or_else(|| VerifyPopError::JwtMalformed("missing 'alg' in header".into()))?;
    if !SUPPORTED_ALGS.contains(&alg) {
        return Err(VerifyPopError::UnsupportedAlg(alg.to_string()));
    }

    let kid = header
        .get("kid")
        .and_then(Value::as_str)
        .ok_or_else(|| VerifyPopError::JwtMalformed("missing 'kid' in header".into()))?
        .to_string();

    let key_id = KeyId::from_str(&kid).map_err(|source| VerifyPopError::KidMalformed {
        kid: kid.clone(),
        source,
    })?;
    let context = resolve_context(store, &kid, &key_id, &args)?;

    if alg != context.key.alg() {
        return Err(VerifyPopError::AlgKeyMismatch {
            alg: alg.to_string(),
            key_type: context.key.alg().to_string(),
        });
    }

    context
        .key
        .verify(signing_input.as_bytes(), &signature_bytes)?;

    let iss = payload
        .get("iss")
        .and_then(Value::as_str)
        .ok_or_else(|| VerifyPopError::JwtMalformed("missing 'iss' in payload".into()))?;

    if iss != context.expected_issuer.to_string() {
        return Err(VerifyPopError::IssMismatch {
            expected: Box::new(context.expected_issuer),
            iss: iss.to_string(),
        });
    }

    let iat = payload
        .get("iat")
        .and_then(Value::as_u64)
        .ok_or_else(|| VerifyPopError::JwtMalformed("missing or non-numeric 'iat'".into()))?;
    let exp = payload
        .get("exp")
        .and_then(Value::as_u64)
        .ok_or_else(|| VerifyPopError::JwtMalformed("missing or non-numeric 'exp'".into()))?;
    let now = unix_time::now();

    if iat > now + IAT_SKEW_SECS {
        return Err(VerifyPopError::NotYetIssued {
            delta: human_duration(iat - now),
        });
    }

    let expired = now >= exp;
    if expired && !args.allow_expired {
        return Err(VerifyPopError::Expired {
            exp_iso: unix_time::iso8601(exp),
            delta: human_duration(now - exp),
        });
    }

    let nonce = payload
        .get("nonce")
        .and_then(Value::as_str)
        .ok_or_else(|| VerifyPopError::JwtMalformed("missing 'nonce' in payload".into()))?;
    if let Some(expected) = &args.nonce
        && expected != nonce
    {
        return Err(VerifyPopError::NonceMismatch {
            expected: expected.clone(),
            actual: nonce.to_string(),
        });
    }

    if args.nonce.is_none() {
        eprintln!("warning: no --nonce given, so a replayed PoP is not detected");
    }
    print_summary(&Summary {
        alg,
        kid: &kid,
        iss,
        iat,
        exp,
        nonce,
        expired,
        now,
    });
    Ok(())
}

struct Summary<'a> {
    alg: &'a str,
    kid: &'a str,
    iss: &'a str,
    iat: u64,
    exp: u64,
    nonce: &'a str,
    expired: bool,
    now: u64,
}

struct Context {
    key: VerifyingKey,
    // `payload.iss` must be this DID.
    expected_issuer: DID,
}

fn resolve_context(
    store: &KeyStore,
    kid: &str,
    key_id: &KeyId,
    args: &VerifyPopArgs,
) -> Result<Context, VerifyPopError> {
    let has_did_log = args.did.is_some() || args.input.is_some();
    match key_id {
        KeyId::DidKey(_) if !has_did_log => Err(VerifyPopError::DIDLogRequired),
        KeyId::DidKey(multikey) => {
            let key = VerifyingKey::try_from(
                &PublicKeyMultibase::from_str(multikey).map_err(VerifyPopError::Multikey)?,
            )?;
            let log = load_active_log(store, args)?;
            let update_keys = log.update_keys();
            if !update_keys.iter().any(|k| k == multikey) {
                return Err(VerifyPopError::MultikeyNotInUpdateKeys {
                    source_did: log.did().clone(),
                });
            }
            Ok(Context {
                key,
                expected_issuer: log.did().clone(),
            })
        }
        KeyId::Method(VerificationMethodId { did: kid_did, .. }) if has_did_log => {
            let log = load_active_log(store, args)?;
            if log.did() != kid_did {
                return Err(VerifyPopError::DidMismatch {
                    kid_did: Box::new(kid_did.clone()),
                    source_did: Box::new(log.did().clone()),
                });
            }
            let document = log.did_doc()?;
            let method = document
                .method_for(VerificationRelationship::AssertionMethod, kid)
                .or_else(|| document.method_for(VerificationRelationship::Authentication, kid))
                .ok_or_else(|| VerifyPopError::VerificationMethodMissing(kid.to_string()))?;
            let key = VerifyingKey::try_from(method)?;
            Ok(Context {
                key,
                expected_issuer: kid_did.clone(),
            })
        }
        KeyId::Method(VerificationMethodId {
            did: kid_did,
            fragment,
        }) => {
            let key = resolve_via_keystore(store, kid_did, fragment, kid)?;
            Ok(Context {
                key,
                expected_issuer: kid_did.clone(),
            })
        }
    }
}

// Loads the log given by `--did` or `--input`. The document of a deactivated DID may still list
// keys, so such a log is rejected before any key is looked up.
fn load_active_log(
    store: &KeyStore,
    args: &VerifyPopArgs,
) -> Result<VerifiedDIDLog, VerifyPopError> {
    let source = DIDLogSource::from_args(store, args.did.clone(), args.input.clone())?;
    let log = PersistedDIDLog::load_verified(source)?;
    if log.is_deactivated() {
        return Err(DocumentError::Deactivated(log.did().to_string()).into());
    }
    Ok(log)
}

// Without a DID document the role is taken from the key id, as swiyu-cli and
// the DID Toolbox name them: `auth-key-NN` / `assert-key-NN`. The latest key
// store version is used, so a PoP signed with a rotated-out key fails.
fn resolve_via_keystore(
    store: &KeyStore,
    kid_did: &DID,
    fragment: &str,
    kid: &str,
) -> Result<VerifyingKey, VerifyPopError> {
    let entry = store
        .lookup(kid_did)?
        .ok_or_else(|| VerifyPopError::NotFound(kid_did.clone()))?;

    let role = KeyRole::from_key_id(fragment)
        .ok_or_else(|| VerifyPopError::UnknownKeyId(kid.to_string()))?;
    let unfinished = entry
        .newer_unfinished_versions()?
        .into_iter()
        .find(|version| version.state != UnfinishedState::Abandoned);
    if let Some(version) = unfinished {
        return Err(VerifyPopError::KeyStoreUnfinished {
            role,
            directory: version.directory,
        });
    }
    debug!("resolving kid via keystore role {:?}", role);
    let signing_key = entry.load_ecdsa(role, None)?;
    Ok(VerifyingKey::EcdsaP256(*signing_key.verifying_key()))
}

fn human_duration(total_seconds: u64) -> String {
    let hours = total_seconds / 3600;
    let minutes = (total_seconds % 3600) / 60;
    let seconds = total_seconds % 60;
    if hours > 0 {
        format!("{hours}h {minutes}m")
    } else if minutes > 0 {
        format!("{minutes}m {seconds}s")
    } else {
        format!("{seconds}s")
    }
}

fn print_summary(summary: &Summary<'_>) {
    let _ = (|| -> io::Result<()> {
        use std::io::Write;
        let mut out = io::stdout().lock();
        writeln!(out, "PoP is valid")?;
        writeln!(out, "  alg:              {}", summary.alg)?;
        writeln!(out, "  kid:              {}", terminal::escape(summary.kid))?;
        writeln!(out, "  iss (issuer):     {}", terminal::escape(summary.iss))?;
        writeln!(
            out,
            "  iat (issued at):  {}",
            unix_time::iso8601(summary.iat)
        )?;
        let exp_iso = unix_time::iso8601(summary.exp);
        if summary.expired {
            writeln!(
                out,
                "  exp (expires):    {exp_iso} (expired {} ago)",
                human_duration(summary.now - summary.exp)
            )?;
        } else {
            writeln!(
                out,
                "  exp (expires):    {exp_iso} (in {})",
                human_duration(summary.exp - summary.now)
            )?;
        }
        writeln!(
            out,
            "  nonce:            {}",
            terminal::escape(summary.nonce)
        )?;
        Ok(())
    })();
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use super::*;
    use crate::cmd::did::RotateRole;
    use crate::cmd::did::test_support::{deactivate_did, rotate_did};
    use crate::cmd::pop::create::{CreatePopArgs, cmd_create_pop};
    use crate::cmd::pop::test_support::did_with_log;
    use crate::crypto::generate_eddsa_key_pair;
    use crate::keystore::{KeyStoreEntry, StagedKeys};
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use p256::ecdsa::Signature as EcdsaSignature;
    use p256::ecdsa::signature::Signer as _;
    use serde_json::json;
    use std::fs;
    use std::path::Path;
    use swiyu_core::jws::SigningKey;

    fn test_did() -> DID {
        DID::from_str("did:webvh:QmAbc123xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:example.com")
            .unwrap()
    }

    fn make_store() -> (tempfile::TempDir, KeyStore, KeyStoreEntry) {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(dir.path()).unwrap();
        let entry = store.commit(StagedKeys::generate(), &test_did()).unwrap();
        (dir, store, entry)
    }

    fn produce_jwt(
        store: &KeyStore,
        entry: &KeyStoreEntry,
        log_path: Option<&Path>,
        role: KeyRole,
        nonce: &str,
        ttl: u64,
    ) -> String {
        let outdir = tempfile::tempdir().unwrap();
        let path = outdir.path().join("pop.jwt");
        cmd_create_pop(
            store,
            CreatePopArgs {
                did: DIDTarget::Hash(entry.hash().to_string()),
                input: log_path.map(Path::to_path_buf),
                role,
                nonce: Some(nonce.into()),
                ttl: NonZeroU64::new(ttl).unwrap(),
                version: None,
                out: Some(path.clone()),
                force: false,
            },
        )
        .unwrap();
        fs::read_to_string(&path).unwrap()
    }

    // For claims that `pop create` does not write.
    fn assertion_jwt(entry: &KeyStoreEntry, issuer: &str, iat: u64, exp: u64) -> String {
        let signing_key = entry.load_ecdsa(KeyRole::Assertion, None).unwrap();
        let kid = format!("{}#assert-key-01", entry.did());
        let payload = json!({ "iss": issuer, "iat": iat, "exp": exp, "nonce": "n" });
        SigningKey::EcdsaP256(signing_key).sign_compact(&kid, &payload)
    }

    fn args(jwt: &str) -> VerifyPopArgs {
        VerifyPopArgs {
            jwt: Some(jwt.to_string()),
            jwt_file: None,
            did: None,
            input: None,
            nonce: None,
            allow_expired: false,
        }
    }

    #[test]
    fn ed25519_did_key_without_a_did_log_is_rejected() {
        // Anyone can sign with a new key and claim any DID as the issuer.
        let (_dir, store, entry) = make_store();
        let jwt = produce_jwt(&store, &entry, None, KeyRole::Authorized, "nonce-1", 3600);
        let err = cmd_verify_pop(&store, args(&jwt)).unwrap_err();
        assert!(matches!(err, VerifyPopError::DIDLogRequired));
    }

    #[test]
    fn ed25519_did_key_with_input_validates_update_keys() {
        // With --input pointing to the DID's log, verify-pop additionally checks
        // that the multikey is in parameters.updateKeys.
        let (_dir, store, entry, log_path) = did_with_log();
        let jwt = produce_jwt(&store, &entry, None, KeyRole::Authorized, "n", 3600);
        let mut a = args(&jwt);
        a.input = Some(log_path);
        cmd_verify_pop(&store, a).expect("multikey is in updateKeys");
    }

    #[test]
    fn ed25519_did_key_with_input_iss_must_match_log_did() {
        let (_dir, store, entry, log_path) = did_with_log();
        let signing_key = entry.load_eddsa(KeyRole::Authorized, None).unwrap();
        let multikey = PublicKeyMultibase::from(&signing_key.verifying_key()).to_string();
        let kid = KeyId::DidKey(multikey).to_string();
        let now = unix_time::now();
        let payload = json!({
            "iss": "did:webvh:Qmotherxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:example.com",   // not the log's DID
            "iat": now,
            "exp": now + 3600,
            "nonce": "n",
        });
        let jwt = SigningKey::Ed25519(signing_key).sign_compact(&kid, &payload);
        let mut a = args(&jwt);
        a.input = Some(log_path);
        let err = cmd_verify_pop(&store, a).unwrap_err();
        assert!(matches!(err, VerifyPopError::IssMismatch { .. }));
    }

    #[test]
    fn ed25519_did_key_with_input_unknown_multikey_rejected() {
        // Use one DID's log but sign with a *different* key whose multikey
        // is not in the log's updateKeys. Verify must reject.
        let (_dir_a, _store_a, _entry_a, log_path) = did_with_log();

        // Generate an unrelated keypair, sign manually, present a kid built from
        // the unrelated multikey.
        let (other_key, _) = generate_eddsa_key_pair();
        let multikey = PublicKeyMultibase::from(&other_key.verifying_key()).to_string();
        let kid = KeyId::DidKey(multikey).to_string();

        // We need a separate keystore for the verifier: it must not see the
        // log's DID via keystore (but log_path provides it). The store is unused
        // for did:key resolution.
        let dir = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(dir.path()).unwrap();

        let now = unix_time::now();
        let payload = json!({
            "iss": "did:webvh:QmirreLevantxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:example.com",
            "iat": now,
            "exp": now + 3600,
            "nonce": "n",
        });
        let jwt = SigningKey::Ed25519(other_key).sign_compact(&kid, &payload);
        let mut a = args(&jwt);
        a.input = Some(log_path);
        let err = cmd_verify_pop(&store, a).unwrap_err();
        assert!(matches!(
            err,
            VerifyPopError::MultikeyNotInUpdateKeys { .. }
        ));
    }

    #[test]
    fn p256_roundtrip_assertion_role() {
        let (_dir, store, entry, log_path) = did_with_log();
        let jwt = produce_jwt(
            &store,
            &entry,
            Some(&log_path),
            KeyRole::Assertion,
            "nonce-2",
            3600,
        );
        cmd_verify_pop(&store, args(&jwt)).expect("must verify");
    }

    #[test]
    fn highest_lifetime_does_not_overflow() {
        let (_dir, store, entry, log_path) = did_with_log();
        let jwt = produce_jwt(
            &store,
            &entry,
            Some(&log_path),
            KeyRole::Assertion,
            "nonce",
            u64::MAX,
        );
        cmd_verify_pop(&store, args(&jwt)).expect("must verify");
    }

    #[test]
    fn p256_roundtrip_authentication_role() {
        let (_dir, store, entry, log_path) = did_with_log();
        let jwt = produce_jwt(
            &store,
            &entry,
            Some(&log_path),
            KeyRole::Authentication,
            "nonce-3",
            3600,
        );
        cmd_verify_pop(&store, args(&jwt)).expect("must verify");
    }

    #[test]
    fn nonce_match_is_enforced_when_provided() {
        let (_dir, store, entry, log_path) = did_with_log();
        let jwt = produce_jwt(
            &store,
            &entry,
            Some(&log_path),
            KeyRole::Assertion,
            "the-nonce",
            3600,
        );
        let mut a = args(&jwt);
        a.nonce = Some("the-nonce".into());
        cmd_verify_pop(&store, a).expect("must verify");
    }

    #[test]
    fn nonce_mismatch_is_rejected() {
        let (_dir, store, entry, log_path) = did_with_log();
        let jwt = produce_jwt(
            &store,
            &entry,
            Some(&log_path),
            KeyRole::Assertion,
            "real-nonce",
            3600,
        );
        let mut a = args(&jwt);
        a.nonce = Some("wrong-nonce".into());
        let err = cmd_verify_pop(&store, a).unwrap_err();
        assert!(matches!(err, VerifyPopError::NonceMismatch { .. }));
    }

    #[test]
    fn tampered_signature_is_rejected() {
        let (_dir, store, entry, log_path) = did_with_log();
        let jwt = produce_jwt(
            &store,
            &entry,
            Some(&log_path),
            KeyRole::Assertion,
            "n",
            3600,
        );
        let mut parts: Vec<String> = jwt.split('.').map(String::from).collect();
        let mut sig = URL_SAFE_NO_PAD.decode(&parts[2]).unwrap();
        sig[0] ^= 0xff;
        parts[2] = URL_SAFE_NO_PAD.encode(&sig);
        let tampered = parts.join(".");
        let err = cmd_verify_pop(&store, args(&tampered)).unwrap_err();
        assert!(matches!(err, VerifyPopError::SignatureInvalid));
    }

    #[test]
    fn alg_none_is_rejected() {
        let (_dir, store, entry, log_path) = did_with_log();
        let jwt = produce_jwt(
            &store,
            &entry,
            Some(&log_path),
            KeyRole::Assertion,
            "n",
            3600,
        );
        let parts: Vec<&str> = jwt.split('.').collect();
        let header = json!({ "alg": "none", "kid": "did:webvh:QmXxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:example.com#assert-key-01" });
        let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let forged = format!("{}.{}.{}", header_b64, parts[1], parts[2]);
        let err = cmd_verify_pop(&store, args(&forged)).unwrap_err();
        assert!(matches!(err, VerifyPopError::UnsupportedAlg(s) if s == "none"));
    }

    #[test]
    fn iss_mismatch_for_fragment_kid_rejected() {
        let (_dir, store, entry) = make_store();
        let now = unix_time::now();
        let jwt = assertion_jwt(
            &entry,
            "did:webvh:Qmotherxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:example.com",
            now,
            now + 3600,
        );
        let err = cmd_verify_pop(&store, args(&jwt)).unwrap_err();
        assert!(matches!(err, VerifyPopError::IssMismatch { .. }));
    }

    #[test]
    fn expired_jwt_is_rejected_by_default() {
        let (_dir, store, entry) = make_store();
        let now = unix_time::now();
        let jwt = assertion_jwt(&entry, &entry.did().to_string(), now - 7200, now - 3600);
        let err = cmd_verify_pop(&store, args(&jwt)).unwrap_err();
        assert!(matches!(err, VerifyPopError::Expired { .. }));
    }

    #[test]
    fn allow_expired_accepts_expired() {
        let (_dir, store, entry) = make_store();
        let now = unix_time::now();
        let jwt = assertion_jwt(&entry, &entry.did().to_string(), now - 7200, now - 3600);
        let mut a = args(&jwt);
        a.allow_expired = true;
        cmd_verify_pop(&store, a).expect("--allow-expired makes this pass");
    }

    #[test]
    fn iat_in_future_is_rejected() {
        let (_dir, store, entry) = make_store();
        let now = unix_time::now();
        let jwt = assertion_jwt(&entry, &entry.did().to_string(), now + 3600, now + 7200);
        let err = cmd_verify_pop(&store, args(&jwt)).unwrap_err();
        assert!(matches!(err, VerifyPopError::NotYetIssued { .. }));
    }

    #[test]
    fn no_jwt_input_rejected() {
        let (_dir, store, _entry) = make_store();
        let err = cmd_verify_pop(
            &store,
            VerifyPopArgs {
                jwt: None,
                jwt_file: None,
                did: None,
                input: None,
                nonce: None,
                allow_expired: false,
            },
        )
        .unwrap_err();
        assert!(matches!(err, VerifyPopError::NoJwt));
    }

    #[test]
    fn human_duration_shows_the_two_largest_units() {
        assert_eq!(human_duration(4320), "1h 12m");
        assert_eq!(human_duration(3570), "59m 30s");
        assert_eq!(human_duration(5), "5s");
    }

    #[test]
    fn malformed_jwt_two_parts_rejected() {
        let (_dir, store, _entry) = make_store();
        let err = cmd_verify_pop(&store, args("only.two")).unwrap_err();
        assert!(matches!(err, VerifyPopError::Jws(_)));
    }

    #[test]
    fn jwt_file_input_works() {
        let (_dir, store, entry, log_path) = did_with_log();
        let jwt = produce_jwt(
            &store,
            &entry,
            Some(&log_path),
            KeyRole::Assertion,
            "n",
            3600,
        );
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pop.jwt");
        fs::write(&path, &jwt).unwrap();
        cmd_verify_pop(
            &store,
            VerifyPopArgs {
                jwt: None,
                jwt_file: Some(path),
                did: None,
                input: None,
                nonce: None,
                allow_expired: false,
            },
        )
        .expect("must verify from file");
    }

    #[test]
    fn alg_eddsa_with_es256_key_mismatch_is_rejected() {
        let (_dir, store, entry) = make_store();
        let signing_key = entry.load_ecdsa(KeyRole::Assertion, None).unwrap();
        let kid = format!("{}#assert-key-01", entry.did());
        let now = unix_time::now();
        let header = json!({ "alg": "EdDSA", "kid": kid });
        let payload = json!({
            "iss": entry.did().to_string(),
            "iat": now,
            "exp": now + 3600,
            "nonce": "n",
        });
        let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
        let signing_input = format!("{header_b64}.{payload_b64}");
        let sig: EcdsaSignature = signing_key.sign(signing_input.as_bytes());
        let forged = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()));
        let err = cmd_verify_pop(&store, args(&forged)).unwrap_err();
        assert!(matches!(err, VerifyPopError::AlgKeyMismatch { .. }));
    }

    #[test]
    fn pop_verifies_with_and_without_the_did_log() {
        let (_dir, store, entry, log_path) = did_with_log();
        for role in [KeyRole::Assertion, KeyRole::Authentication] {
            let jwt = produce_jwt(&store, &entry, Some(&log_path), role, "n", 3600);

            cmd_verify_pop(&store, args(&jwt)).expect("verifies via the key store");
            let mut with_log = args(&jwt);
            with_log.input = Some(log_path.clone());
            cmd_verify_pop(&store, with_log).expect("verifies via the DID document");
        }
    }

    #[test]
    fn pop_of_a_deactivated_did_is_rejected() {
        let (_dir, store, entry, log_path) = did_with_log();
        let roles = [
            KeyRole::Authorized,
            KeyRole::Assertion,
            KeyRole::Authentication,
        ];
        let jwts = roles.map(|role| produce_jwt(&store, &entry, Some(&log_path), role, "n", 3600));
        deactivate_did(&store, &log_path);

        for jwt in &jwts {
            let mut with_log = args(jwt);
            with_log.input = Some(log_path.clone());
            assert!(matches!(
                cmd_verify_pop(&store, with_log),
                Err(VerifyPopError::DidDoc(DocumentError::Deactivated(_)))
            ));
        }
    }

    // The log may already name the keys of the incomplete version, so the older key may be
    // replaced.
    #[test]
    fn pop_is_not_checked_against_a_key_store_with_an_incomplete_version() {
        let (dir, store, entry, log_path) = did_with_log();
        let role = KeyRole::Assertion;
        let jwt = produce_jwt(&store, &entry, Some(&log_path), role, "n", 3600);
        let entry_directory = dir.path().join("keys").join(entry.hash());
        fs::create_dir(entry_directory.join("0002.pending-Ab12Cd")).unwrap();
        cmd_verify_pop(&store, args(&jwt)).expect("no log names these keys");
        fs::create_dir(entry_directory.join("0002")).unwrap();

        let error = cmd_verify_pop(&store, args(&jwt)).unwrap_err();
        assert!(error.to_string().contains("--input"), "{error}");

        let mut with_log = args(&jwt);
        with_log.input = Some(log_path);
        cmd_verify_pop(&store, with_log).expect("the log tells which key is current");
    }

    fn args_with_log(jwt: &str, log_path: &Path) -> VerifyPopArgs {
        VerifyPopArgs {
            input: Some(log_path.to_path_buf()),
            ..args(jwt)
        }
    }

    #[test]
    fn pop_signed_with_a_replaced_authorized_key_is_rejected() {
        let (_dir, store, entry, log_path) = did_with_log();
        let jwt = produce_jwt(&store, &entry, None, KeyRole::Authorized, "n", 3600);
        cmd_verify_pop(&store, args_with_log(&jwt, &log_path)).expect("the key is in use");

        rotate_did(&store, &log_path, vec![RotateRole::Authorized]);

        assert!(matches!(
            cmd_verify_pop(&store, args_with_log(&jwt, &log_path)),
            Err(VerifyPopError::MultikeyNotInUpdateKeys { .. })
        ));
    }

    #[test]
    fn pop_signed_with_a_replaced_key_of_the_did_document_is_rejected() {
        for (role, rotated) in [
            (KeyRole::Assertion, RotateRole::Assertion),
            (KeyRole::Authentication, RotateRole::Authentication),
        ] {
            let (_dir, store, entry, log_path) = did_with_log();
            let jwt = produce_jwt(&store, &entry, Some(&log_path), role, "n", 3600);
            cmd_verify_pop(&store, args(&jwt)).expect("the key is in use");

            rotate_did(&store, &log_path, vec![rotated]);

            assert!(matches!(
                cmd_verify_pop(&store, args(&jwt)),
                Err(VerifyPopError::SignatureInvalid)
            ));
            // The id of the key is not used again, so the log tells it is gone.
            assert!(matches!(
                cmd_verify_pop(&store, args_with_log(&jwt, &log_path)),
                Err(VerifyPopError::VerificationMethodMissing(_))
            ));
        }
    }

    #[test]
    fn pop_is_rejected_with_the_log_of_another_did() {
        let (_dir, store, entry, log_path) = did_with_log();
        let (_other_dir, _other_store, _other_entry, other_log_path) = did_with_log();

        for role in [KeyRole::Assertion, KeyRole::Authentication] {
            let jwt = produce_jwt(&store, &entry, Some(&log_path), role, "n", 3600);
            assert!(matches!(
                cmd_verify_pop(&store, args_with_log(&jwt, &other_log_path)),
                Err(VerifyPopError::DidMismatch { .. })
            ));
        }
        let jwt = produce_jwt(&store, &entry, None, KeyRole::Authorized, "n", 3600);
        assert!(matches!(
            cmd_verify_pop(&store, args_with_log(&jwt, &other_log_path)),
            Err(VerifyPopError::MultikeyNotInUpdateKeys { .. })
        ));
    }

    // The signature is right, but the log does not list a key with this id.
    #[test]
    fn kid_that_is_not_in_the_did_document_is_rejected() {
        let (_dir, store, entry, log_path) = did_with_log();
        let signing_key = entry.load_ecdsa(KeyRole::Assertion, None).unwrap();
        let now = unix_time::now();
        let payload = json!({
            "iss": entry.did().to_string(), "iat": now, "exp": now + 3600, "nonce": "n"
        });
        let kid = format!("{}#assert-key-99", entry.did());
        let jwt = SigningKey::EcdsaP256(signing_key).sign_compact(&kid, &payload);

        match cmd_verify_pop(&store, args_with_log(&jwt, &log_path)) {
            Err(VerifyPopError::VerificationMethodMissing(missing)) => assert_eq!(missing, kid),
            other => panic!("expected VerificationMethodMissing, got {other:?}"),
        }
    }
}
