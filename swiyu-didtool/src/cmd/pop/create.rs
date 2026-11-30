use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::Signer as _;
use rand::RngCore;
use rand::rngs::OsRng;
use serde_json::json;

use swiyu_core::diddoc::public_keys::ed25519_verifying_key_to_multikey;
use swiyu_core::diddoc::{
    DIDDoc, DIDDocError, PublicKey, PublicKeyJWK, VerificationMethod, VerificationMethodOrRef,
};
use swiyu_core::didlog::{DIDDocState, DIDLog};

use crate::cmd::didlog::{LogError, current_did, load_log};
use crate::cmd::{ResolveError, resolve_entry};
use crate::keystore::{KeyRole, KeyStore, KeyStoreEntry, KeyStoreError};

pub struct CreatePopArgs {
    pub did: String,
    /// Local DID log to take the key ids from; `None` fetches the published
    /// log of `did` over HTTPS.
    pub input: Option<PathBuf>,
    pub role: KeyRole,
    pub nonce: Option<String>,
    pub ttl: u64,
    pub version: Option<u32>,
    pub out: Option<PathBuf>,
    pub force: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum CreatePopError {
    #[error("--ttl must be a positive integer")]
    InvalidTtl,
    #[error("--force is only meaningful with --out")]
    ForceWithoutOut,
    #[error("file '{}' already exists; pass --force to overwrite", path.display())]
    FileExists { path: PathBuf },
    #[error("cannot write '{}': {source}", path.display())]
    WriteOutput {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("cannot write to stdout: {0}")]
    WriteStdout(std::io::Error),
    #[error(
        "the {role} key{} is not referenced from the {relationship} of the latest DID document of {did}; \
         is the DID log current?",
        version.map(|version| format!(" (key store version {version})")).unwrap_or_default()
    )]
    KeyNotInDidDocument {
        role: &'static str,
        relationship: &'static str,
        did: String,
        version: Option<u32>,
    },
    #[error("the DID log belongs to {log_did}, not to {did}")]
    DidMismatch { did: String, log_did: String },
    #[error("the DID log is empty")]
    EmptyLog,
    #[error("the latest DID document is a JSON Patch; only full documents are supported")]
    PatchState,
    #[error(transparent)]
    DidDoc(#[from] DIDDocError),
    #[error(transparent)]
    Log(#[from] LogError),
    #[error(transparent)]
    Resolve(#[from] ResolveError),
    #[error(transparent)]
    KeyStore(#[from] KeyStoreError),
}

pub fn cmd_create_pop(store: &KeyStore, args: CreatePopArgs) -> Result<(), CreatePopError> {
    if args.ttl == 0 {
        return Err(CreatePopError::InvalidTtl);
    }
    if args.force && args.out.is_none() {
        return Err(CreatePopError::ForceWithoutOut);
    }

    let entry = resolve_entry(store, &args.did)?;
    let nonce = match args.nonce {
        Some(n) => n,
        None => {
            let n = generate_nonce();
            eprintln!("generated nonce: {n}");
            n
        }
    };

    let jwt = create_pop_jwt(
        store,
        &entry,
        args.role,
        args.version,
        args.input.as_deref(),
        &nonce,
        args.ttl,
    )?;

    write_output(&jwt, args.out.as_deref(), args.force)?;
    Ok(())
}

/// Creates a compact PoP JWT for `entry`'s `role` key: header `{alg, kid}`,
/// payload `{iss, iat, exp, nonce}` with `exp = iat + ttl`. For the P-256
/// keys the `kid` comes from the DID document (`input`, or the published log
/// fetched over HTTPS).
pub(crate) fn create_pop_jwt(
    store: &KeyStore,
    entry: &KeyStoreEntry,
    role: KeyRole,
    version: Option<u32>,
    input: Option<&Path>,
    nonce: &str,
    ttl: u64,
) -> Result<String, CreatePopError> {
    let did = entry.did().to_string();
    let (kid, signer) = resolve_role(store, entry, role, version, input)?;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let header = json!({ "alg": signer.alg(), "kid": kid });
    let payload = json!({
        "iss": did,
        "iat": now,
        "exp": now + ttl,
        "nonce": nonce,
    });

    let header_bytes = serde_json::to_vec(&header).expect("header is serialisable");
    let payload_bytes = serde_json::to_vec(&payload).expect("payload is serialisable");
    let header_b64 = URL_SAFE_NO_PAD.encode(&header_bytes);
    let payload_b64 = URL_SAFE_NO_PAD.encode(&payload_bytes);
    let signing_input = format!("{header_b64}.{payload_b64}");

    let signature = signer.sign(signing_input.as_bytes());
    let signature_b64 = URL_SAFE_NO_PAD.encode(&signature);
    Ok(format!("{signing_input}.{signature_b64}"))
}

enum Signer {
    Eddsa(ed25519_dalek::SigningKey),
    Ecdsa(p256::ecdsa::SigningKey),
}

impl Signer {
    fn alg(&self) -> &'static str {
        match self {
            Self::Eddsa(_) => "EdDSA",
            Self::Ecdsa(_) => "ES256",
        }
    }

    fn sign(&self, msg: &[u8]) -> Vec<u8> {
        match self {
            Self::Eddsa(k) => k.sign(msg).to_bytes().to_vec(),
            Self::Ecdsa(k) => {
                let sig: p256::ecdsa::Signature = k.sign(msg);
                sig.to_bytes().to_vec()
            }
        }
    }
}

/// The `kid` of the authorized key is its `did:key`. The P-256 keys are named
/// by the DID document, which differs by method and changes on rotation
/// (`#assertion-key-01` for did:tdw, `#assert-key-01`, `#assert-key-02`, …
/// for did:webvh), so their `kid` is looked up in the latest DID document.
fn resolve_role(
    store: &KeyStore,
    entry: &KeyStoreEntry,
    role: KeyRole,
    version: Option<u32>,
    input: Option<&Path>,
) -> Result<(String, Signer), CreatePopError> {
    let (relationship, role_name) = match role {
        KeyRole::Authorized => {
            let signing_key = entry.load_eddsa(role, version)?;
            let pub_bytes = signing_key.verifying_key().to_bytes();
            let multikey = ed25519_verifying_key_to_multikey(&pub_bytes);
            let kid = format!("did:key:{multikey}#{multikey}");
            return Ok((kid, Signer::Eddsa(signing_key)));
        }
        KeyRole::Authentication => (Relationship::Authentication, "authentication"),
        KeyRole::Assertion => (Relationship::AssertionMethod, "assertion"),
    };
    let signing_key = entry.load_ecdsa(role, version)?;

    let did = entry.did().to_string();
    let loaded = match input {
        Some(path) => load_log(store, None, Some(path.to_path_buf()))?,
        None => load_log(store, Some(did.clone()), None)?,
    };
    let log_did = current_did(&loaded.log).ok_or(CreatePopError::EmptyLog)?;
    if log_did != did {
        return Err(CreatePopError::DidMismatch { did, log_did });
    }
    let document = latest_did_document(&loaded.log)?;
    match find_key_id(&document, relationship, signing_key.verifying_key()) {
        Some(kid) => Ok((kid, Signer::Ecdsa(signing_key))),
        None => Err(CreatePopError::KeyNotInDidDocument {
            role: role_name,
            relationship: relationship.name(),
            did,
            version,
        }),
    }
}

#[derive(Clone, Copy)]
enum Relationship {
    Authentication,
    AssertionMethod,
}

impl Relationship {
    fn name(self) -> &'static str {
        match self {
            Relationship::Authentication => "authentication",
            Relationship::AssertionMethod => "assertionMethod",
        }
    }
}

fn latest_did_document(log: &DIDLog) -> Result<DIDDoc, CreatePopError> {
    let last = log.entries().last().ok_or(CreatePopError::EmptyLog)?;
    let DIDDocState::Value(document) = last.did_doc_state() else {
        return Err(CreatePopError::PatchState);
    };
    Ok(DIDDoc::try_from(document)?)
}

/// The id of the verification method in `relationship` whose public key is
/// `key`.
fn find_key_id(
    document: &DIDDoc,
    relationship: Relationship,
    key: &p256::ecdsa::VerifyingKey,
) -> Option<String> {
    let references = match relationship {
        Relationship::Authentication => document.authentication(),
        Relationship::AssertionMethod => document.assertion_method(),
    };
    for reference in references {
        let method = match reference {
            VerificationMethodOrRef::Embedded(method) => Some(method.as_ref()),
            VerificationMethodOrRef::Reference(id) => document
                .verification_method()
                .iter()
                .find(|method| method.id() == id),
        };
        if let Some(method) = method
            && holds_p256_key(method, key)
        {
            return Some(method.id().to_string());
        }
    }
    None
}

fn holds_p256_key(method: &VerificationMethod, key: &p256::ecdsa::VerifyingKey) -> bool {
    let PublicKey::Jwk(jwk) = method.public_key() else {
        return false;
    };
    let PublicKeyJWK::EC(ec_key) = jwk.as_ref() else {
        return false;
    };
    match p256::ecdsa::VerifyingKey::try_from(ec_key) {
        Ok(method_key) => &method_key == key,
        Err(_) => false,
    }
}

fn generate_nonce() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn write_output(jwt: &str, out: Option<&Path>, force: bool) -> Result<(), CreatePopError> {
    match out {
        Some(path) => {
            if path.exists() && !force {
                return Err(CreatePopError::FileExists {
                    path: path.to_path_buf(),
                });
            }
            std::fs::write(path, jwt.as_bytes()).map_err(|source| CreatePopError::WriteOutput {
                path: path.to_path_buf(),
                source,
            })
        }
        None => std::io::stdout()
            .write_all(jwt.as_bytes())
            .map_err(CreatePopError::WriteStdout),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cmd::did::create::{CreateArgs, cmd_create};
    use crate::cmd::did::rotate::{RotateArgs, RotateRole, cmd_rotate};
    use ed25519_dalek::Verifier as _;
    use swiyu_core::didlog::LogEntryFormat;

    fn create_did(format: LogEntryFormat) -> (tempfile::TempDir, KeyStore, KeyStoreEntry, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(&dir.path().join("keys")).unwrap();
        let log_path = dir.path().join("did.jsonl");
        cmd_create(
            &store,
            CreateArgs {
                url: Some("https://example.com/dids/2b8e9049".into()),
                swiyu: false,
                partner_id: None,
                registry_url: None,
                entry_id: None,
                allocate: false,
                no_publish: false,
                format,
                out: log_path.clone(),
                authorized_key: None,
                authentication_key: None,
                assertion_key: None,
            },
        )
        .unwrap();
        let summary = store.list().unwrap().into_iter().next().unwrap();
        let entry = store.lookup_by_hash(&summary.hash).unwrap().unwrap();
        (dir, store, entry, log_path)
    }

    fn make_store() -> (tempfile::TempDir, KeyStore, KeyStoreEntry, PathBuf) {
        create_did(LogEntryFormat::WebVH10)
    }

    fn run_to_file(
        store: &KeyStore,
        entry: &KeyStoreEntry,
        log_path: &Path,
        role: KeyRole,
        nonce: Option<&str>,
        ttl: u64,
    ) -> (tempfile::TempDir, PathBuf, String) {
        let outdir = tempfile::tempdir().unwrap();
        let path = outdir.path().join("pop.jwt");
        cmd_create_pop(
            store,
            CreatePopArgs {
                did: entry.hash().to_string(),
                input: Some(log_path.to_path_buf()),
                role,
                nonce: nonce.map(String::from),
                ttl,
                version: None,
                out: Some(path.clone()),
                force: false,
            },
        )
        .unwrap();
        let jwt = std::fs::read_to_string(&path).unwrap();
        (outdir, path, jwt)
    }

    fn split(jwt: &str) -> (String, String, Vec<u8>) {
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3, "expected 3 JWT parts");
        let header_json = String::from_utf8(URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
        let payload_json = String::from_utf8(URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        let signature = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
        (header_json, payload_json, signature)
    }

    #[test]
    fn ed25519_roundtrip_authorized_role() {
        let (_dir, store, entry, log_path) = make_store();
        let (_outdir, _path, jwt) = run_to_file(
            &store,
            &entry,
            &log_path,
            KeyRole::Authorized,
            Some("n1"),
            60,
        );
        let (header_json, payload_json, signature) = split(&jwt);
        let header: serde_json::Value = serde_json::from_str(&header_json).unwrap();
        let payload: serde_json::Value = serde_json::from_str(&payload_json).unwrap();

        assert_eq!(header["alg"], "EdDSA");
        assert!(header["kid"].as_str().unwrap().starts_with("did:key:z6Mk"));
        assert_eq!(payload["iss"], entry.did());
        assert_eq!(payload["nonce"], "n1");
        assert_eq!(
            payload["exp"].as_u64().unwrap(),
            payload["iat"].as_u64().unwrap() + 60
        );

        let signing_input = jwt.rsplit_once('.').unwrap().0;
        let signing_key = entry.load_eddsa(KeyRole::Authorized, None).unwrap();
        let verifying_key = signing_key.verifying_key();
        let sig_bytes: [u8; 64] = signature.try_into().expect("ed25519 sig is 64 bytes");
        let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);
        verifying_key
            .verify(signing_input.as_bytes(), &sig)
            .expect("signature verifies");
    }

    #[test]
    fn p256_roundtrip_assertion_role() {
        let (_dir, store, entry, log_path) = make_store();
        let (_outdir, _path, jwt) = run_to_file(
            &store,
            &entry,
            &log_path,
            KeyRole::Assertion,
            Some("n2"),
            30,
        );
        let (header_json, payload_json, signature) = split(&jwt);
        let header: serde_json::Value = serde_json::from_str(&header_json).unwrap();
        let payload: serde_json::Value = serde_json::from_str(&payload_json).unwrap();

        assert_eq!(header["alg"], "ES256");
        assert_eq!(header["kid"], format!("{}#assert-key-01", entry.did()));
        assert_eq!(payload["nonce"], "n2");

        let signing_input = jwt.rsplit_once('.').unwrap().0;
        let signing_key = entry.load_ecdsa(KeyRole::Assertion, None).unwrap();
        let verifying_key = *signing_key.verifying_key();
        let sig = p256::ecdsa::Signature::from_slice(&signature).unwrap();
        verifying_key
            .verify(signing_input.as_bytes(), &sig)
            .expect("signature verifies");
    }

    #[test]
    fn p256_authentication_role_kid_shape() {
        let (_dir, store, entry, log_path) = make_store();
        let (_outdir, _path, jwt) = run_to_file(
            &store,
            &entry,
            &log_path,
            KeyRole::Authentication,
            Some("n3"),
            30,
        );
        let (header_json, _, _) = split(&jwt);
        let header: serde_json::Value = serde_json::from_str(&header_json).unwrap();
        assert_eq!(header["kid"], format!("{}#auth-key-01", entry.did()));
        assert_eq!(header["alg"], "ES256");
    }

    #[test]
    fn ttl_zero_is_rejected() {
        let (_dir, store, entry, log_path) = make_store();
        let err = cmd_create_pop(
            &store,
            CreatePopArgs {
                did: entry.hash().to_string(),
                input: Some(log_path.clone()),
                role: KeyRole::Assertion,
                nonce: Some("x".into()),
                ttl: 0,
                version: None,
                out: None,
                force: false,
            },
        )
        .unwrap_err();
        assert!(matches!(err, CreatePopError::InvalidTtl));
    }

    #[test]
    fn force_without_out_is_rejected() {
        let (_dir, store, entry, log_path) = make_store();
        let err = cmd_create_pop(
            &store,
            CreatePopArgs {
                did: entry.hash().to_string(),
                input: Some(log_path.clone()),
                role: KeyRole::Assertion,
                nonce: Some("x".into()),
                ttl: 60,
                version: None,
                out: None,
                force: true,
            },
        )
        .unwrap_err();
        assert!(matches!(err, CreatePopError::ForceWithoutOut));
    }

    #[test]
    fn missing_entry_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(dir.path()).unwrap();
        let err = cmd_create_pop(
            &store,
            CreatePopArgs {
                did: "0a1b2c3d4e5f".into(),
                input: None,
                role: KeyRole::Assertion,
                nonce: Some("x".into()),
                ttl: 60,
                version: None,
                out: None,
                force: false,
            },
        )
        .unwrap_err();
        assert!(matches!(
            err,
            CreatePopError::Resolve(ResolveError::NotFound(_))
        ));
    }

    #[test]
    fn auto_generated_nonce_is_22_chars() {
        let (_dir, store, entry, log_path) = make_store();
        let (_outdir, _path, jwt) =
            run_to_file(&store, &entry, &log_path, KeyRole::Assertion, None, 30);
        let (_, payload_json, _) = split(&jwt);
        let payload: serde_json::Value = serde_json::from_str(&payload_json).unwrap();
        let nonce = payload["nonce"].as_str().unwrap();
        // 16 raw bytes → 22 chars unpadded base64url.
        assert_eq!(nonce.len(), 22);
    }

    #[test]
    fn out_existing_file_without_force_is_rejected() {
        let (_dir, store, entry, log_path) = make_store();
        let outdir = tempfile::tempdir().unwrap();
        let path = outdir.path().join("pop.jwt");
        std::fs::write(&path, "preexisting").unwrap();

        let err = cmd_create_pop(
            &store,
            CreatePopArgs {
                did: entry.hash().to_string(),
                input: Some(log_path.clone()),
                role: KeyRole::Assertion,
                nonce: Some("x".into()),
                ttl: 60,
                version: None,
                out: Some(path.clone()),
                force: false,
            },
        )
        .unwrap_err();
        assert!(matches!(err, CreatePopError::FileExists { .. }));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "preexisting");
    }

    #[test]
    fn out_existing_file_with_force_overwrites() {
        let (_dir, store, entry, log_path) = make_store();
        let outdir = tempfile::tempdir().unwrap();
        let path = outdir.path().join("pop.jwt");
        std::fs::write(&path, "preexisting").unwrap();

        cmd_create_pop(
            &store,
            CreatePopArgs {
                did: entry.hash().to_string(),
                input: Some(log_path.clone()),
                role: KeyRole::Assertion,
                nonce: Some("x".into()),
                ttl: 60,
                version: None,
                out: Some(path.clone()),
                force: true,
            },
        )
        .unwrap();

        let written = std::fs::read_to_string(&path).unwrap();
        assert_ne!(written, "preexisting");
        assert_eq!(written.split('.').count(), 3);
    }

    #[test]
    fn jwt_has_no_trailing_newline() {
        let (_dir, store, entry, log_path) = make_store();
        let (_outdir, _path, jwt) =
            run_to_file(&store, &entry, &log_path, KeyRole::Assertion, Some("x"), 30);
        assert!(!jwt.ends_with('\n'));
    }

    fn header_kid(jwt: &str) -> String {
        let (header_json, _, _) = split(jwt);
        let header: serde_json::Value = serde_json::from_str(&header_json).unwrap();
        header["kid"].as_str().unwrap().to_string()
    }

    #[test]
    fn tdw_assertion_kid_uses_the_tdw_name() {
        let (_dir, store, entry, log_path) = create_did(LogEntryFormat::TDW03);
        let (_outdir, _path, jwt) =
            run_to_file(&store, &entry, &log_path, KeyRole::Assertion, Some("n"), 30);
        assert_eq!(
            header_kid(&jwt),
            format!("{}#assertion-key-01", entry.did())
        );
    }

    fn rotate_assertion_key(store: &KeyStore, log_path: &Path) {
        cmd_rotate(
            store,
            RotateArgs {
                did: None,
                input: Some(log_path.to_path_buf()),
                rotate: vec![RotateRole::Assertion],
                authorized_key: None,
                authentication_key: None,
                assertion_key: None,
                out: None,
                force: false,
                no_publish: true,
                partner_id: None,
                registry_url: None,
            },
        )
        .unwrap();
    }

    #[test]
    fn webvh_kid_follows_the_rotated_key() {
        let (_dir, store, entry, log_path) = make_store();
        rotate_assertion_key(&store, &log_path);

        let (_outdir, _path, jwt) =
            run_to_file(&store, &entry, &log_path, KeyRole::Assertion, Some("n"), 30);
        assert_eq!(header_kid(&jwt), format!("{}#assert-key-02", entry.did()));
    }

    #[test]
    fn rotated_out_key_is_not_in_the_did_document() {
        let (_dir, store, entry, log_path) = make_store();
        rotate_assertion_key(&store, &log_path);

        let error = cmd_create_pop(
            &store,
            CreatePopArgs {
                did: entry.hash().to_string(),
                input: Some(log_path.clone()),
                role: KeyRole::Assertion,
                nonce: Some("x".into()),
                ttl: 60,
                version: Some(1),
                out: None,
                force: false,
            },
        )
        .unwrap_err();
        assert!(matches!(
            error,
            CreatePopError::KeyNotInDidDocument {
                relationship: "assertionMethod",
                ..
            }
        ));
    }

    #[test]
    fn log_of_another_did_is_rejected() {
        let (_dir, store, entry, _log_path) = make_store();
        let (_other_dir, _other_store, _other_entry, other_log_path) = make_store();

        let error = cmd_create_pop(
            &store,
            CreatePopArgs {
                did: entry.hash().to_string(),
                input: Some(other_log_path),
                role: KeyRole::Assertion,
                nonce: Some("x".into()),
                ttl: 60,
                version: None,
                out: None,
                force: false,
            },
        )
        .unwrap_err();
        assert!(matches!(error, CreatePopError::DidMismatch { .. }));
    }

    #[test]
    fn authorized_role_needs_no_did_log() {
        let (_dir, store, entry, _log_path) = make_store();
        let outdir = tempfile::tempdir().unwrap();
        let path = outdir.path().join("pop.jwt");
        cmd_create_pop(
            &store,
            CreatePopArgs {
                did: entry.hash().to_string(),
                input: Some(outdir.path().join("does-not-exist.jsonl")),
                role: KeyRole::Authorized,
                nonce: Some("x".into()),
                ttl: 60,
                version: None,
                out: Some(path),
                force: false,
            },
        )
        .unwrap();
    }
}
