use std::path::PathBuf;
use std::str::FromStr;

use tracing::debug;

use swiyu_core::did::{DID, DIDError};
use swiyu_core::didlog::DIDLogEntry;
use swiyu_core::didlog::entry_edits::finish_update_entry;

use super::{build_updated_log, version_time};
use crate::cmd::didlog::{DIDLogSource, LogError, PersistedDIDLog};
use crate::cmd::file::{self, WriteLogError};
use crate::cmd::{RegistryArgsError, require_registry_credentials};
use crate::keystore::{KeyRole, KeyStore, KeyStoreError};
use crate::swiyu::{self, SwiyuError};

pub struct DeactivateArgs {
    pub did: Option<String>,
    pub input: Option<PathBuf>,
    pub out: Option<PathBuf>,
    pub force: bool,
    pub no_publish: bool,
    pub partner_id: Option<String>,
    pub registry_url: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum DeactivateError {
    #[error("DID is already deactivated (latest entry's parameters.deactivated == true)")]
    AlreadyDeactivated,
    #[error("DID log is empty — nothing to deactivate")]
    EmptyLog,
    #[error("could not extract a DID from the log (the latest DID document has no id)")]
    DidNotInLog,
    #[error("invalid DID '{0}': {1}")]
    Did(String, DIDError),
    #[error("no key store entry for DID '{0}' — cannot sign deactivate entry")]
    KeyStoreMiss(String),
    #[error(transparent)]
    WriteLog(#[from] WriteLogError),
    #[error(transparent)]
    RegistryArgs(#[from] RegistryArgsError),
    #[error("cannot extract registry identifier (UUID) from DID '{0}'")]
    IdentifierExtraction(String),
    #[error(
        "DID log deactivated and saved locally, but registry upload failed: {source} — retry manually with the file at {}", path.display()
    )]
    PublishFailed {
        #[source]
        source: SwiyuError,
        path: PathBuf,
    },
    #[error(
        "registry upload of deactivation entry failed: {source} — entry saved to fallback file {}; retry manually with this file", path.display()
    )]
    PublishFailedPending {
        #[source]
        source: SwiyuError,
        path: PathBuf,
    },
    #[error(
        "--did used without --out and --no-publish set: the deactivation entry would have nowhere to go (use --out to save it locally, or drop --no-publish to publish to the registry)"
    )]
    NoTarget,
    #[error(transparent)]
    KeyStore(#[from] KeyStoreError),
    #[error(transparent)]
    Load(#[from] LogError),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

pub fn cmd_deactivate(store: &KeyStore, args: DeactivateArgs) -> Result<(), DeactivateError> {
    // With --did, the log is fetched over HTTPS and there is no local file to
    // append to. Combined with --no-publish and no --out, the deactivation
    // entry would be discarded — reject early.
    if args.did.is_some() && args.out.is_none() && args.no_publish {
        return Err(DeactivateError::NoTarget);
    }

    // Check the registry settings before anything is signed or written, so a
    // missing partner ID can't leave a local log the registry never saw.
    let registry_credentials = if args.no_publish {
        None
    } else {
        Some(require_registry_credentials(
            args.partner_id,
            args.registry_url,
            " (or use --no-publish)",
        )?)
    };

    // --- load existing log ---
    let loaded = PersistedDIDLog::load(DIDLogSource::from_args(
        store,
        args.did.clone(),
        args.input.clone(),
    )?)?;
    if loaded.log.entries().is_empty() {
        return Err(DeactivateError::EmptyLog);
    }
    let last = loaded.log.entries().last().unwrap();
    if last.parameters().deactivated() == Some(true) {
        return Err(DeactivateError::AlreadyDeactivated);
    }
    let prev_version_id = last.version_id().to_string();
    let prev_version_time = last.version_time().to_string();

    // --- previous DID document (used unchanged in the deactivation entry) ---
    let prev_doc = last.did_doc().clone();

    // --- resolve DID + previous key store entry ---
    let did_str = loaded.log.did().ok_or(DeactivateError::DidNotInLog)?;
    let did = DID::from_str(&did_str).map_err(|e| DeactivateError::Did(did_str.clone(), e))?;
    let publish_target = match registry_credentials {
        Some((partner_id, registry_url)) => {
            let identifier = did
                .registry_identifier()
                .ok_or_else(|| DeactivateError::IdentifierExtraction(did_str.clone()))?
                .to_string();
            Some((partner_id, registry_url, identifier))
        }
        None => None,
    };
    let entry = store
        .lookup(&did)?
        .ok_or_else(|| DeactivateError::KeyStoreMiss(did_str.clone()))?;
    let prev_version = entry.latest_version()?;
    let prev_authorized = entry.load_eddsa(KeyRole::Authorized, Some(prev_version))?;

    // --- new versionTime ---
    let new_version_time = version_time(Some(&prev_version_time));

    // --- entry: signed by the current authorized key ---
    let deactivation_entry =
        DIDLogEntry::new_deactivation(&prev_version_id, prev_doc, &new_version_time);
    let next_seq = loaded.log.entries().len() as u32 + 1;
    let (entry_value, new_version_id) =
        finish_update_entry(deactivation_entry, next_seq, &prev_authorized);
    debug!("new versionId: {}", new_version_id);

    // --- write log (atomic-rename, --out, or skip for --did without --out) ---
    let new_line = serde_json::to_string(&entry_value)?;
    let updated_log = build_updated_log(&loaded, &new_line);
    let written_to = file::write_log(
        &updated_log,
        loaded.source_path.as_deref(),
        args.out.as_deref(),
        args.force,
    )?;
    if let Some(path) = &written_to {
        debug!("wrote deactivation log to {}", path.display());
    } else {
        debug!("no local log file written; persistence relies on registry publish");
    }

    // --- publish (unless --no-publish) ---
    let mut published_url: Option<String> = None;
    if let Some((partner_id, registry_url, identifier)) = &publish_target {
        debug!("publishing deactivation to registry");
        if let Err(source) =
            swiyu::publish_entry(registry_url, partner_id, identifier, updated_log.trim_end())
        {
            return Err(match &written_to {
                Some(path) => DeactivateError::PublishFailed {
                    source,
                    path: path.clone(),
                },
                None => {
                    let pending = file::write_pending_log(&updated_log)?;
                    DeactivateError::PublishFailedPending {
                        source,
                        path: pending,
                    }
                }
            });
        }
        published_url = Some(did.log_url());
    }

    println!("Deactivated DID: {did_str}");
    println!("New versionId: {new_version_id}");
    if let Some(path) = &written_to {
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
    use crate::cmd::did::{CreateArgs, cmd_create};
    use serde_json::{Value, json};
    use std::fs;
    use std::path::Path;
    use swiyu_core::didlog::DIDLog;

    fn create_did(store: &KeyStore, log_path: &Path) {
        cmd_create(
            store,
            CreateArgs {
                url: Some(
                    "https://identifier-reg.example/api/v1/did/2b8e9049-1505-49a7-bcc1-a2bc73a987b8"
                        .into(),
                ),
                swiyu: false,
                partner_id: None,
                registry_url: None,
                entry_id: None,
                allocate: false,
                no_publish: false,
                out: log_path.to_path_buf(),
                authorized_key: None,
                authentication_key: None,
                assertion_key: None,
            },
        )
        .unwrap();
    }

    fn deactivate_args(log_path: &Path) -> DeactivateArgs {
        DeactivateArgs {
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
            Err(DeactivateError::RegistryArgs(
                RegistryArgsError::PartnerIdMissing(_)
            ))
        ));
        assert_eq!(fs::read_to_string(&log_path).unwrap(), before);
    }
}
