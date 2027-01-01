use std::num::NonZeroU64;
use std::path::PathBuf;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::Rng;
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;

use super::{PopJwtError, create_pop_jwt};
use crate::cmd::file::{self, OutputError};
use crate::keystore::{DIDTarget, KeyRole, KeyStore, KeyStoreError};

pub struct CreatePopArgs {
    pub did: DIDTarget,
    // Local DID log to take the key ids from; `None` fetches the published
    // log of `did` over HTTPS.
    pub input: Option<PathBuf>,
    pub role: KeyRole,
    pub nonce: Option<String>,
    pub ttl: NonZeroU64,
    pub version: Option<u32>,
    pub out: Option<PathBuf>,
    pub force: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum CreatePopError {
    #[error("--force is only meaningful with --out")]
    ForceWithoutOut,
    #[error(transparent)]
    Output(#[from] OutputError),
    #[error(transparent)]
    Jwt(#[from] PopJwtError),
    #[error(transparent)]
    KeyStore(#[from] KeyStoreError),
}

pub fn cmd_create_pop(store: &KeyStore, args: CreatePopArgs) -> Result<(), CreatePopError> {
    if args.force && args.out.is_none() {
        return Err(CreatePopError::ForceWithoutOut);
    }

    let entry = store.lookup_target(&args.did)?;
    let nonce = match args.nonce {
        Some(n) => n,
        None => {
            let n = generate_nonce();
            eprintln!("generated nonce: {n}");
            n
        }
    };

    let jwt = create_pop_jwt(
        &entry,
        args.role,
        args.version,
        args.input.as_deref(),
        &nonce,
        args.ttl,
    )?;

    file::write_output(&jwt, args.out.as_deref(), args.force)?;
    Ok(())
}

fn generate_nonce() -> String {
    let mut bytes = [0u8; 16];
    UnwrapErr(SysRng).fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::cmd::did::create::{CreateArgs, cmd_create};
    use crate::cmd::did::rotate::{RotateArgs, RotateRole, cmd_rotate};
    use crate::cmd::did::test_support::deactivate_did;
    use crate::cmd::did::{LogUpdateArgs, NextKeyArgs};
    use crate::cmd::pop::verify::VerifyPopError;
    use crate::keystore::{KeyStoreEntry, StagedKeys};
    use ed25519_dalek::Verifier as _;
    use ed25519_dalek::{Signature as Ed25519Signature, SigningKey as Ed25519SigningKey};
    use p256::ecdsa::{Signature as EcdsaSignature, SigningKey as EcdsaSigningKey};
    use std::fs;
    use std::str::FromStr;
    use swiyu_core::didlog::{DIDLog, DocumentError};

    // The log in `trusted_issuer_did.jsonl` plus an entry that deactivates the DID but keeps its
    // document. `did deactivate` removes the keys, so it cannot create such a log.
    const DEACTIVATED_LOG_WITH_KEYS: &str =
        include_str!("../../../tests/fixtures/deactivated_did_with_keys.jsonl");

    fn make_store() -> (tempfile::TempDir, KeyStore, KeyStoreEntry, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(&dir.path().join("keys")).unwrap();
        let log_path = dir.path().join("did.jsonl");
        cmd_create(
            &store,
            CreateArgs {
                log_url: Some("https://example.com/dids/2b8e9049".into()),
                partner_id: None,
                registry_url: None,
                entry_id: None,
                allocate: false,
                no_publish: false,
                out: log_path.clone(),
                force: false,
                authorized_key: None,
                authentication_key: None,
                assertion_key: None,
                next_keys: NextKeyArgs::default(),
            },
        )
        .unwrap();
        let summary = store.list().unwrap().into_iter().next().unwrap();
        let entry = store.lookup_by_hash(&summary.hash).unwrap().unwrap();
        (dir, store, entry, log_path)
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
                did: DIDTarget::Hash(entry.hash().to_string()),
                input: Some(log_path.to_path_buf()),
                role,
                nonce: nonce.map(String::from),
                ttl: NonZeroU64::new(ttl).unwrap(),
                version: None,
                out: Some(path.clone()),
                force: false,
            },
        )
        .unwrap();
        let jwt = fs::read_to_string(&path).unwrap();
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
        assert_eq!(payload["iss"], entry.did().to_string());
        assert_eq!(payload["nonce"], "n1");
        assert_eq!(
            payload["exp"].as_u64().unwrap(),
            payload["iat"].as_u64().unwrap() + 60
        );

        let signing_input = jwt.rsplit_once('.').unwrap().0;
        let signing_key = entry.load_eddsa(KeyRole::Authorized, None).unwrap();
        let verifying_key = signing_key.verifying_key();
        let sig_bytes: [u8; 64] = signature.try_into().expect("ed25519 sig is 64 bytes");
        let sig = Ed25519Signature::from_bytes(&sig_bytes);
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
        let sig = EcdsaSignature::from_slice(&signature).unwrap();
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
    fn force_without_out_is_rejected() {
        let (_dir, store, entry, log_path) = make_store();
        let err = cmd_create_pop(
            &store,
            CreatePopArgs {
                did: DIDTarget::Hash(entry.hash().to_string()),
                input: Some(log_path.clone()),
                role: KeyRole::Assertion,
                nonce: Some("x".into()),
                ttl: NonZeroU64::new(60).unwrap(),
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
                did: DIDTarget::Hash("0a1b2c3d4e5f".into()),
                input: None,
                role: KeyRole::Assertion,
                nonce: Some("x".into()),
                ttl: NonZeroU64::new(60).unwrap(),
                version: None,
                out: None,
                force: false,
            },
        )
        .unwrap_err();
        assert!(matches!(
            err,
            CreatePopError::KeyStore(KeyStoreError::NotFound(_))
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
        fs::write(&path, "preexisting").unwrap();

        let err = cmd_create_pop(
            &store,
            CreatePopArgs {
                did: DIDTarget::Hash(entry.hash().to_string()),
                input: Some(log_path.clone()),
                role: KeyRole::Assertion,
                nonce: Some("x".into()),
                ttl: NonZeroU64::new(60).unwrap(),
                version: None,
                out: Some(path.clone()),
                force: false,
            },
        )
        .unwrap_err();
        assert!(matches!(
            err,
            CreatePopError::Output(OutputError::FileExists { .. })
        ));
        assert_eq!(fs::read_to_string(&path).unwrap(), "preexisting");
    }

    #[test]
    fn out_existing_file_with_force_overwrites() {
        let (_dir, store, entry, log_path) = make_store();
        let outdir = tempfile::tempdir().unwrap();
        let path = outdir.path().join("pop.jwt");
        fs::write(&path, "preexisting").unwrap();

        cmd_create_pop(
            &store,
            CreatePopArgs {
                did: DIDTarget::Hash(entry.hash().to_string()),
                input: Some(log_path.clone()),
                role: KeyRole::Assertion,
                nonce: Some("x".into()),
                ttl: NonZeroU64::new(60).unwrap(),
                version: None,
                out: Some(path.clone()),
                force: true,
            },
        )
        .unwrap();

        let written = fs::read_to_string(&path).unwrap();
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

    fn rotate_assertion_key(store: &KeyStore, log_path: &Path) {
        cmd_rotate(
            store,
            RotateArgs {
                log: LogUpdateArgs {
                    did: None,
                    input: Some(log_path.to_path_buf()),
                    out: None,
                    force: false,
                    no_publish: true,
                    partner_id: None,
                    registry_url: None,
                },
                rotate: vec![RotateRole::Assertion],
                authorized_key: None,
                authentication_key: None,
                assertion_key: None,
                next_keys: NextKeyArgs::default(),
                end_pre_rotation: false,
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
                did: DIDTarget::Hash(entry.hash().to_string()),
                input: Some(log_path.clone()),
                role: KeyRole::Assertion,
                nonce: Some("x".into()),
                ttl: NonZeroU64::new(60).unwrap(),
                version: Some(1),
                out: None,
                force: false,
            },
        )
        .unwrap_err();
        assert!(matches!(
            error,
            CreatePopError::Jwt(PopJwtError::KeyNotInDidDocument {
                relationship: "assertionMethod",
                ..
            })
        ));
    }

    #[test]
    fn log_of_another_did_is_rejected() {
        let (_dir, store, entry, _log_path) = make_store();
        let (_other_dir, _other_store, _other_entry, other_log_path) = make_store();

        let error = cmd_create_pop(
            &store,
            CreatePopArgs {
                did: DIDTarget::Hash(entry.hash().to_string()),
                input: Some(other_log_path),
                role: KeyRole::Assertion,
                nonce: Some("x".into()),
                ttl: NonZeroU64::new(60).unwrap(),
                version: None,
                out: None,
                force: false,
            },
        )
        .unwrap_err();
        assert!(matches!(
            error,
            CreatePopError::Jwt(PopJwtError::DidMismatch { .. })
        ));
    }

    #[test]
    fn authorized_role_needs_no_did_log() {
        let (_dir, store, entry, _log_path) = make_store();
        let outdir = tempfile::tempdir().unwrap();
        let path = outdir.path().join("pop.jwt");
        cmd_create_pop(
            &store,
            CreatePopArgs {
                did: DIDTarget::Hash(entry.hash().to_string()),
                input: Some(outdir.path().join("does-not-exist.jsonl")),
                role: KeyRole::Authorized,
                nonce: Some("x".into()),
                ttl: NonZeroU64::new(60).unwrap(),
                version: None,
                out: Some(path),
                force: false,
            },
        )
        .unwrap();
    }

    fn create_from_log(
        store: &KeyStore,
        entry: &KeyStoreEntry,
        log_path: &Path,
        role: KeyRole,
    ) -> Result<(), CreatePopError> {
        cmd_create_pop(
            store,
            CreatePopArgs {
                did: DIDTarget::Hash(entry.hash().to_string()),
                input: Some(log_path.to_path_buf()),
                role,
                nonce: Some("x".into()),
                ttl: NonZeroU64::new(60).unwrap(),
                version: None,
                out: Some(log_path.with_extension("jwt")),
                force: true,
            },
        )
    }

    fn assert_refused_as_deactivated(
        store: &KeyStore,
        entry: &KeyStoreEntry,
        log_path: &Path,
        role: KeyRole,
    ) {
        let error = create_from_log(store, entry, log_path, role).unwrap_err();
        assert!(matches!(
            error,
            CreatePopError::Jwt(PopJwtError::DidDoc(DocumentError::Deactivated(_)))
        ));
        assert_eq!(
            error.to_string(),
            VerifyPopError::DIDDeactivated(entry.did().clone()).to_string()
        );
    }

    #[test]
    fn deactivated_did_without_keys_in_its_document_is_refused() {
        let (_dir, store, entry, log_path) = make_store();
        deactivate_did(&store, &log_path);

        for role in [KeyRole::Assertion, KeyRole::Authentication] {
            assert_refused_as_deactivated(&store, &entry, &log_path, role);
        }
    }

    #[test]
    fn deactivated_did_with_keys_in_its_document_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(&dir.path().join("keys")).unwrap();
        // The private keys of the DID in the fixture.
        let keys = StagedKeys::from_parts(
            Ed25519SigningKey::from_bytes(&[7; 32]),
            EcdsaSigningKey::from_slice(&[1; 32]).unwrap(),
            EcdsaSigningKey::from_slice(&[2; 32]).unwrap(),
        );
        let log = DIDLog::from_str(DEACTIVATED_LOG_WITH_KEYS).unwrap();
        let entry = store.commit(keys, &log.did().unwrap().unwrap()).unwrap();

        let deactivated_log_path = dir.path().join("deactivated.jsonl");
        fs::write(&deactivated_log_path, DEACTIVATED_LOG_WITH_KEYS).unwrap();
        let active_log_path = dir.path().join("active.jsonl");
        let genesis_line = DEACTIVATED_LOG_WITH_KEYS.lines().next().unwrap();
        fs::write(&active_log_path, genesis_line).unwrap();

        for role in [KeyRole::Assertion, KeyRole::Authentication] {
            create_from_log(&store, &entry, &active_log_path, role)
                .expect("the keys are accepted before the deactivation");
            assert_refused_as_deactivated(&store, &entry, &deactivated_log_path, role);
        }
    }
}
