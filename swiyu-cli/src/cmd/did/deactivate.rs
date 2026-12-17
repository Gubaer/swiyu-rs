use swiyu_core::didlog::DIDLogEntry;

use super::{LogUpdate, LogUpdateArgs, LogUpdateError, version_time};
use crate::keystore::{KeyRole, KeyStore, KeyStoreError};

#[derive(Debug, thiserror::Error)]
pub enum DeactivateError {
    #[error("DID is already deactivated (latest entry's parameters.deactivated == true)")]
    AlreadyDeactivated,
    #[error(transparent)]
    Update(#[from] LogUpdateError),
    #[error(transparent)]
    KeyStore(#[from] KeyStoreError),
}

pub fn cmd_deactivate(store: &KeyStore, args: LogUpdateArgs) -> Result<(), DeactivateError> {
    let update = LogUpdate::prepare(store, args)?;
    let last = update.last_entry();
    if last.parameters().deactivated() == Some(true) {
        return Err(DeactivateError::AlreadyDeactivated);
    }

    // The deactivation entry keeps the previous DID document and is signed by
    // the current authorized key.
    let key_store_entry = update.key_store_entry();
    let authorized =
        key_store_entry.load_eddsa(KeyRole::Authorized, Some(key_store_entry.latest_version()?))?;
    let deactivation_entry = DIDLogEntry::new_deactivation(
        last.version_id(),
        last.did_doc().clone(),
        &version_time(Some(last.version_time())),
    );
    let appended = update.append(deactivation_entry, &authorized)?;
    let published_url = update.publish(&appended)?;

    println!("Deactivated DID: {}", update.did());
    println!("New versionId: {}", appended.version_id);
    if let Some(path) = &appended.written_to {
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
    use crate::cmd::did::{CreateArgs, cmd_create};
    use serde_json::{Value, json};
    use std::fs;
    use std::path::Path;
    use std::str::FromStr;
    use swiyu_core::did::DID;
    use swiyu_core::didlog::DIDLog;

    fn create_did(store: &KeyStore, log_path: &Path) {
        cmd_create(
            store,
            CreateArgs {
                log_url: Some(
                    "https://identifier-reg.example/api/v1/did/2b8e9049-1505-49a7-bcc1-a2bc73a987b8"
                        .into(),
                ),
                partner_id: None,
                registry_url: None,
                entry_id: None,
                allocate: false,
                no_publish: false,
                out: log_path.to_path_buf(),
                force: false,
                authorized_key: None,
                authentication_key: None,
                assertion_key: None,
            },
        )
        .unwrap();
    }

    fn deactivate_args(log_path: &Path) -> LogUpdateArgs {
        LogUpdateArgs {
            did: None,
            input: Some(log_path.to_path_buf()),
            out: None,
            force: false,
            no_publish: true,
            partner_id: None,
            registry_url: None,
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
            Err(DeactivateError::AlreadyDeactivated)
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
        args.no_publish = false;
        args.registry_url = Some("https://identifier-reg.example".into());

        assert!(matches!(
            cmd_deactivate(&store, args),
            Err(DeactivateError::Update(LogUpdateError::RegistryArgs(
                RegistryArgsError::PartnerIdMissing { .. }
            )))
        ));
        assert_eq!(fs::read_to_string(&log_path).unwrap(), before);
    }
}
