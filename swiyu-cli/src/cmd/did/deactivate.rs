use std::path::PathBuf;

use swiyu_core::diddoc::public_keys::ed25519_verifying_key_to_multikey;
use swiyu_core::didlog::DIDLogEntry;

use super::{LogUpdate, LogUpdateArgs, LogUpdateError, version_time};
use crate::crypto::{CryptoError, read_private_key_eddsa};
use crate::keystore::{KeyRole, KeyStore, KeyStoreError};
use crate::swiyu::{self, ConnectIdentifierRegistry};

pub struct DeactivateArgs {
    pub log: LogUpdateArgs,
    // The prepared key of a DID with key pre-rotation.
    pub authorized_key: Option<PathBuf>,
}

#[derive(Debug, thiserror::Error)]
pub enum DeactivateError {
    #[error("--authorized-key: {0}")]
    AuthorizedKey(#[source] CryptoError),
    #[error(
        "--authorized-key is only for a DID with key pre-rotation, which this DID does not use"
    )]
    PreRotationNotActive,
    #[error(transparent)]
    Update(#[from] LogUpdateError),
    #[error(transparent)]
    KeyStore(#[from] KeyStoreError),
}

pub fn cmd_deactivate(store: &KeyStore, args: DeactivateArgs) -> Result<(), DeactivateError> {
    deactivate(store, args, swiyu::connect_identifier_registry)
}

fn deactivate(
    store: &KeyStore,
    args: DeactivateArgs,
    connect: ConnectIdentifierRegistry,
) -> Result<(), DeactivateError> {
    let mut update = LogUpdate::prepare(store, args.log)?;
    let signing_key = match (&args.authorized_key, update.is_pre_rotation_active()) {
        (Some(path), true) => {
            let key = read_private_key_eddsa(path).map_err(DeactivateError::AuthorizedKey)?;
            update.check_prepared_key(&key)?;
            let last = update.last_entry();
            let entry = DIDLogEntry::new_pre_rotation_end(
                last.version_id(),
                last.did_doc().clone(),
                &ed25519_verifying_key_to_multikey(key.verifying_key().as_bytes()),
                &version_time(Some(last.version_time())),
            );
            update.append(entry, &key)?;
            key
        }
        (None, true) => return Err(LogUpdateError::PreparedKeyMissing.into()),
        (Some(_), false) => return Err(DeactivateError::PreRotationNotActive),
        (None, false) => {
            let key_store_entry = update.key_store_entry();
            key_store_entry.load_eddsa(KeyRole::Authorized, None)?
        }
    };

    let last = update.last_entry();
    let deactivation_entry = DIDLogEntry::new_deactivation(
        last.version_id(),
        last.did_doc().clone(),
        &version_time(Some(last.version_time())),
    );
    update.append(deactivation_entry, &signing_key)?;
    update.save()?;
    let published_url = update.publish(connect)?;

    println!("Deactivated DID: {}", update.did());
    println!("New versionId: {}", update.last_entry().version_id());
    if let Some(path) = update.written_to() {
        println!("Saved DID log: {}", path.display());
    }
    if let Some(url) = published_url {
        println!("Published to registry: {url}");
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cmd::did::RegistryArgsError;
    use crate::cmd::did::test_support::{
        PARTNER_ID, connect_mock, create_did, mock_registry, uploaded_log,
    };
    use serde_json::{Value, json};
    use std::fs;
    use std::path::Path;
    use std::str::FromStr;
    use swiyu_core::did::DID;
    use swiyu_core::didlog::DIDLog;

    fn deactivate_args(log_path: &Path) -> DeactivateArgs {
        DeactivateArgs {
            log: LogUpdateArgs {
                did: None,
                input: Some(log_path.to_path_buf()),
                out: None,
                force: false,
                no_publish: true,
                partner_id: None,
                registry_url: None,
            },
            authorized_key: None,
        }
    }

    #[test]
    fn deactivation_verifies_and_cannot_be_repeated() {
        let directory = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(&directory.path().join("keys")).unwrap();
        let log_path = directory.path().join("did.jsonl");
        create_did(&store, &log_path);

        cmd_deactivate(&store, deactivate_args(&log_path)).unwrap();

        let text = fs::read_to_string(&log_path).unwrap();
        let entries: Vec<Value> = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(entries.len(), 2);
        let genesis_document = &entries[0]["state"];
        assert_eq!(
            &entries[1]["parameters"],
            &json!({ "deactivated": true, "updateKeys": [] })
        );
        assert_eq!(
            &entries[1]["state"],
            &json!({
                "id": genesis_document["id"],
                "profile_version": "swiss-profile-anchor:1.0.0",
            })
        );

        let did = DID::from_str(genesis_document["id"].as_str().unwrap()).unwrap();
        let log = DIDLog::from_str(&text).unwrap();
        log.verify(&did).expect("deactivated log verifies");

        assert!(matches!(
            cmd_deactivate(&store, deactivate_args(&log_path)),
            Err(DeactivateError::Update(LogUpdateError::AlreadyDeactivated))
        ));
    }

    #[test]
    fn missing_partner_id_leaves_the_log_untouched() {
        let directory = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(&directory.path().join("keys")).unwrap();
        let log_path = directory.path().join("did.jsonl");
        create_did(&store, &log_path);
        let before = fs::read_to_string(&log_path).unwrap();

        let mut args = deactivate_args(&log_path);
        args.log.no_publish = false;
        args.log.registry_url = Some("https://identifier-reg.example".into());

        assert!(matches!(
            cmd_deactivate(&store, args),
            Err(DeactivateError::Update(LogUpdateError::RegistryArgs(
                RegistryArgsError::PartnerIdMissing { .. }
            )))
        ));
        assert_eq!(fs::read_to_string(&log_path).unwrap(), before);
    }

    fn publishing_args(log_path: &Path, registry_url: String) -> DeactivateArgs {
        let mut args = deactivate_args(log_path);
        args.log.no_publish = false;
        args.log.partner_id = Some(PARTNER_ID.into());
        args.log.registry_url = Some(registry_url);
        args
    }

    #[test]
    fn deactivation_uploads_the_whole_log() {
        let directory = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(&directory.path().join("keys")).unwrap();
        let log_path = directory.path().join("did.jsonl");
        create_did(&store, &log_path);
        let server = mock_registry(200);

        deactivate(
            &store,
            publishing_args(&log_path, server.uri()),
            connect_mock,
        )
        .unwrap();

        let text = fs::read_to_string(&log_path).unwrap();
        assert_eq!(text.lines().count(), 2);
        assert_eq!(uploaded_log(&server), text.trim_end());
    }

    #[test]
    fn failed_upload_names_the_file_with_the_deactivated_log() {
        let directory = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(&directory.path().join("keys")).unwrap();
        let log_path = directory.path().join("did.jsonl");
        create_did(&store, &log_path);
        let server = mock_registry(503);

        match deactivate(
            &store,
            publishing_args(&log_path, server.uri()),
            connect_mock,
        ) {
            Err(DeactivateError::Update(LogUpdateError::PublishFailed { path, .. })) => {
                assert_eq!(path, log_path);
            }
            other => panic!("expected PublishFailed, got {other:?}"),
        }

        let log = DIDLog::from_str(&fs::read_to_string(&log_path).unwrap()).unwrap();
        assert!(log.entries().last().unwrap().is_deactivation());
    }
}
