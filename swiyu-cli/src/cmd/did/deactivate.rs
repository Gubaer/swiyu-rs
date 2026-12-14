use std::path::PathBuf;
use std::str::FromStr;

use tracing::debug;

use swiyu_core::did::{DID, DIDError};
use swiyu_core::didlog::entry_edits::finish_update_entry;
use swiyu_core::didlog::{DIDDocState, DIDLogEntry};

use crate::cmd::did::rotate::{
    build_updated_log, compute_version_time, extract_registry_identifier,
};
use crate::cmd::didlog::{LogError, current_did, load_log};
use crate::keystore::{KeyRole, KeyStore, KeyStoreError};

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
    #[error("could not extract a DID from the log (no entry has a Value state)")]
    DidNotInLog,
    #[error("latest entry's state is a Patch — full DID document required for deactivate")]
    PreviousStateIsPatch,
    #[error("invalid DID '{0}': {1}")]
    Did(String, DIDError),
    #[error("no key store entry for DID '{0}' — cannot sign deactivate entry")]
    KeyStoreMiss(String),
    #[error(transparent)]
    WriteLog(#[from] crate::cmd::file::WriteLogError),
    #[error(transparent)]
    RegistryArgs(#[from] crate::cmd::RegistryArgsError),
    #[error("cannot extract registry identifier (UUID) from DID '{0}'")]
    IdentifierExtraction(String),
    #[error(
        "DID log deactivated and saved locally, but registry upload failed: {source} — retry manually with the file at {}", path.display()
    )]
    PublishFailed {
        #[source]
        source: crate::swiyu::SwiyuError,
        path: PathBuf,
    },
    #[error(
        "registry upload of deactivation entry failed: {source} — entry saved to fallback file {}; retry manually with this file", path.display()
    )]
    PublishFailedPending {
        #[source]
        source: crate::swiyu::SwiyuError,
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

    // --- load existing log ---
    let loaded = load_log(store, args.did.clone(), args.input.clone())?;
    if loaded.log.entries().is_empty() {
        return Err(DeactivateError::EmptyLog);
    }
    let last = loaded.log.entries().last().unwrap();
    let format = last.format().clone();
    if last.parameters().deactivated() == Some(true) {
        return Err(DeactivateError::AlreadyDeactivated);
    }
    let prev_version_id = last.version_id().to_string();
    let prev_version_time = last.version_time().to_string();

    // --- previous DID document (used unchanged in the deactivation entry) ---
    let prev_doc = match last.did_doc_state() {
        DIDDocState::Value(v) => v.clone(),
        DIDDocState::Patch(_) => return Err(DeactivateError::PreviousStateIsPatch),
    };

    // --- resolve DID + previous key store entry ---
    let did_str = current_did(&loaded.log).ok_or(DeactivateError::DidNotInLog)?;
    let did = DID::from_str(&did_str).map_err(|e| DeactivateError::Did(did_str.clone(), e))?;
    let entry = store
        .lookup(&did)?
        .ok_or_else(|| DeactivateError::KeyStoreMiss(did_str.clone()))?;
    let prev_version = entry.latest_version()?;
    let prev_authorized = entry.load_eddsa(KeyRole::Authorized, Some(prev_version))?;

    // --- new versionTime ---
    let new_version_time = compute_version_time(&prev_version_time);

    // --- entry: signed by the current authorized key ---
    let deactivation_entry =
        DIDLogEntry::new_deactivation(&format, &prev_version_id, prev_doc, &new_version_time);
    let next_seq = loaded.log.entries().len() as u32 + 1;
    let (entry_value, new_version_id) =
        finish_update_entry(deactivation_entry, next_seq, &prev_authorized);
    debug!("new versionId: {}", new_version_id);

    // --- write log (atomic-rename, --out, or skip for --did without --out) ---
    let new_line = serde_json::to_string(&entry_value)?;
    let updated_log = build_updated_log(&loaded, &new_line);
    let written_to = crate::cmd::file::write_log(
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
    if !args.no_publish {
        let (partner_id, registry_url) = crate::cmd::require_registry_credentials(
            args.partner_id,
            args.registry_url,
            " (or use --no-publish)",
        )?;
        let identifier = extract_registry_identifier(&did)
            .ok_or_else(|| DeactivateError::IdentifierExtraction(did_str.clone()))?;
        debug!("publishing deactivation to registry");
        if let Err(source) = crate::swiyu::publish_entry(
            &registry_url,
            &partner_id,
            &identifier,
            updated_log.trim_end(),
        ) {
            return Err(match &written_to {
                Some(path) => DeactivateError::PublishFailed {
                    source,
                    path: path.clone(),
                },
                None => {
                    let pending = crate::cmd::file::write_pending_log(&updated_log)?;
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
    use serde_json::{Value, json};
    use swiyu_core::didlog::verify::verify_log;
    use swiyu_core::didlog::{DIDLog, LogEntryFormat};

    fn create_did(store: &KeyStore, log_path: &std::path::Path, format: LogEntryFormat) {
        crate::cmd::did::cmd_create(
            store,
            crate::cmd::did::CreateArgs {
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
                format,
                out: log_path.to_path_buf(),
                authorized_key: None,
                authentication_key: None,
                assertion_key: None,
            },
        )
        .unwrap();
    }

    fn deactivate_args(log_path: &std::path::Path) -> DeactivateArgs {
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
    fn deactivation_verifies_and_cannot_be_repeated_in_both_formats() {
        for format in [LogEntryFormat::TDW03, LogEntryFormat::WebVH10] {
            let directory = tempfile::tempdir().unwrap();
            let store = KeyStore::open_or_create(&directory.path().join("keys")).unwrap();
            let log_path = directory.path().join("did.jsonl");
            create_did(&store, &log_path, format.clone());

            cmd_deactivate(&store, deactivate_args(&log_path)).unwrap();

            let text = std::fs::read_to_string(&log_path).unwrap();
            let entries: Vec<Value> = text
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            assert_eq!(entries.len(), 2);
            let (parameters, genesis_document, final_document) = match format {
                LogEntryFormat::TDW03 => (
                    &entries[1][2],
                    &entries[0][3]["value"],
                    &entries[1][3]["value"],
                ),
                LogEntryFormat::WebVH10 => (
                    &entries[1]["parameters"],
                    &entries[0]["state"],
                    &entries[1]["state"],
                ),
            };
            assert_eq!(
                parameters,
                &json!({ "deactivated": true, "updateKeys": [] })
            );
            match format {
                LogEntryFormat::TDW03 => assert_eq!(final_document, genesis_document),
                LogEntryFormat::WebVH10 => assert_eq!(
                    final_document,
                    &json!({
                        "id": genesis_document["id"],
                        "profile_version": "swiss-profile-anchor:1.0.0",
                    })
                ),
            }

            let did = DID::from_str(genesis_document["id"].as_str().unwrap()).unwrap();
            let log = DIDLog::try_from_jsonl(&text).unwrap();
            verify_log(&log, &did).expect("deactivated log verifies");

            assert!(matches!(
                cmd_deactivate(&store, deactivate_args(&log_path)),
                Err(DeactivateError::AlreadyDeactivated)
            ));
        }
    }
}
