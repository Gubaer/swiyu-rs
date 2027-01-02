use std::path::PathBuf;

use super::{LogUpdate, LogUpdateArgs, LogUpdateError};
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
            key
        }
        (None, true) => return Err(LogUpdateError::PreparedKeyMissing.into()),
        (Some(_), false) => return Err(DeactivateError::PreRotationNotActive),
        (None, false) => {
            let key_store_entry = update.key_store_entry();
            key_store_entry.load_eddsa(KeyRole::Authorized, None)?
        }
    };

    update.deactivate(&signing_key)?;
    update.save()?;
    let published_url = update.publish(connect)?;

    println!("Deactivated DID: {}", update.did());
    println!("New versionId: {}", update.latest_entry().version_id());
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
        connect_mock, deactivate_did, local_update_args, mock_registry, publishing_update_args,
        store_with_did, uploaded_log,
    };
    use serde_json::{Value, json};
    use std::fs;
    use std::str::FromStr;
    use swiyu_core::did::DID;
    use swiyu_core::didlog::DIDLog;

    fn deactivate_args(log: LogUpdateArgs) -> DeactivateArgs {
        DeactivateArgs {
            log,
            authorized_key: None,
        }
    }

    #[test]
    fn deactivation_verifies_and_cannot_be_repeated() {
        let (_directory, store, log_path) = store_with_did();

        deactivate_did(&store, &log_path);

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
            cmd_deactivate(&store, deactivate_args(local_update_args(&log_path))),
            Err(DeactivateError::Update(LogUpdateError::AlreadyDeactivated))
        ));
    }

    #[test]
    fn missing_partner_id_leaves_the_log_untouched() {
        let (_directory, store, log_path) = store_with_did();
        let before = fs::read_to_string(&log_path).unwrap();

        let mut args = deactivate_args(local_update_args(&log_path));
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

    #[test]
    fn deactivation_uploads_the_whole_log() {
        let (_directory, store, log_path) = store_with_did();
        let server = mock_registry(200);

        deactivate(
            &store,
            deactivate_args(publishing_update_args(&log_path, server.uri())),
            connect_mock,
        )
        .unwrap();

        let text = fs::read_to_string(&log_path).unwrap();
        assert_eq!(text.lines().count(), 2);
        assert_eq!(uploaded_log(&server), text.trim_end());
    }

    #[test]
    fn failed_upload_names_the_file_with_the_deactivated_log() {
        let (_directory, store, log_path) = store_with_did();
        let server = mock_registry(503);

        match deactivate(
            &store,
            deactivate_args(publishing_update_args(&log_path, server.uri())),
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
