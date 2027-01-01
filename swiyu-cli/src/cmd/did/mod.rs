pub mod create;
pub mod deactivate;
pub mod next_keys;
pub mod rotate;
pub mod spaces;
#[cfg(test)]
pub(crate) mod test_support;

pub use create::{CreateArgs, cmd_create};
pub use deactivate::{DeactivateArgs, cmd_deactivate};
pub use next_keys::NextKeyArgs;
pub use rotate::{RotateArgs, RotateRole, cmd_rotate};
pub use spaces::cmd_spaces;

use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey as Ed25519SigningKey;
use p256::ecdsa::SigningKey as EcdsaSigningKey;
use tracing::debug;

use swiyu_core::did::{DID, DIDError};
use swiyu_core::diddoc::PublicKeyMultibase;
use swiyu_core::didlog::scid::derive_key_hash;
use swiyu_core::didlog::verify::DIDLogVerifyError;
use swiyu_core::didlog::{DIDLogEntry, DIDLogUpdateError, KeyRotation, VerifiedDIDLog};

use crate::cmd::block_on;
use crate::cmd::didlog::{DIDLogSource, LogError, PersistedDIDLog};
use crate::cmd::file::{self, WriteLogError};
use crate::crypto::{
    CryptoError, generate_ecdsa_key_pair, generate_eddsa_key_pair, read_private_key_ecdsa,
    read_private_key_eddsa,
};
use crate::keystore::{DIDTarget, KeyRole, KeyStore, KeyStoreEntry, KeyStoreError};
use crate::swiyu::{ConnectIdentifierRegistry, SwiyuError};

// The SWIYU identifier registry settings are missing. `no_publish_possible`
// adds the hint that `--no-publish` avoids the registry: true for `did rotate`
// and `did deactivate`, false for `did create`, which always needs the registry.
#[derive(Debug, thiserror::Error)]
pub enum RegistryArgsError {
    #[error(
        "provide --partner-id or set SWIYU_PARTNER_ID{}",
        no_publish_hint(*no_publish_possible)
    )]
    PartnerIdMissing { no_publish_possible: bool },
    #[error(
        "provide --registry-url or set SWIYU_IDENTIFIER_REGISTRY_URL{}",
        no_publish_hint(*no_publish_possible)
    )]
    RegistryUrlMissing { no_publish_possible: bool },
}

fn no_publish_hint(no_publish_possible: bool) -> &'static str {
    if no_publish_possible {
        " (or use --no-publish)"
    } else {
        ""
    }
}

// Returns the partner ID and registry URL, or which of them is missing.
fn require_registry_credentials(
    partner_id: Option<String>,
    registry_url: Option<String>,
    no_publish_possible: bool,
) -> Result<(String, String), RegistryArgsError> {
    let partner_id = partner_id.ok_or(RegistryArgsError::PartnerIdMissing {
        no_publish_possible,
    })?;
    let registry_url = registry_url.ok_or(RegistryArgsError::RegistryUrlMissing {
        no_publish_possible,
    })?;
    Ok((partner_id, registry_url))
}

// A new Ed25519 key for `role`: read from `pem_file`, or generated if none is given.
pub(super) fn new_eddsa_key(
    role: KeyRole,
    pem_file: Option<&Path>,
) -> Result<Ed25519SigningKey, CryptoError> {
    match pem_file {
        Some(path) => {
            debug!("importing {role} Ed25519 key from {}", path.display());
            read_private_key_eddsa(path)
        }
        None => {
            debug!("generating {role} Ed25519 key pair");
            Ok(generate_eddsa_key_pair().0)
        }
    }
}

// A new P-256 key for `role`: read from `pem_file`, or generated if none is given.
pub(super) fn new_ecdsa_key(
    role: KeyRole,
    pem_file: Option<&Path>,
) -> Result<EcdsaSigningKey, CryptoError> {
    match pem_file {
        Some(path) => {
            debug!("importing {role} P-256 key from {}", path.display());
            read_private_key_ecdsa(path)
        }
        None => {
            debug!("generating {role} P-256 key pair");
            Ok(generate_ecdsa_key_pair().0)
        }
    }
}

// Where `did rotate` and `did deactivate` read the DID log from, and where the
// log with the new entry goes.
pub struct LogUpdateArgs {
    pub did: Option<DIDTarget>,
    pub input: Option<PathBuf>,
    pub out: Option<PathBuf>,
    pub force: bool,
    pub no_publish: bool,
    pub partner_id: Option<String>,
    pub registry_url: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum LogUpdateError {
    #[error(
        "--did used without --out and --no-publish set: the new log entry would have nowhere to go (use --out to save it locally, or drop --no-publish to publish to the registry)"
    )]
    NoTarget,
    #[error(transparent)]
    RegistryArgs(#[from] RegistryArgsError),
    #[error(transparent)]
    Load(#[from] LogError),
    #[error("DID log is empty — nothing to update")]
    EmptyLog,
    #[error(
        "the DID uses key pre-rotation: pass the prepared private key with --authorized-key (a key generated now would not match the published hash)"
    )]
    PreparedKeyMissing,
    #[error(
        "--authorized-key: the key does not match the hashes the DID log published for its next key ({})", hashes.join(", ")
    )]
    PreparedKeyNotCommitted { hashes: Vec<String> },
    #[error("the DID log would not be valid with the new entry, nothing was written: {0}")]
    InvalidEntry(#[source] DIDLogVerifyError),
    #[error(transparent)]
    Entry(DIDLogUpdateError),
    #[error("DID is already deactivated (latest entry's parameters.deactivated == true)")]
    AlreadyDeactivated,
    #[error("the DID log's DID is invalid: {0}")]
    Did(#[from] DIDError),
    #[error("cannot extract registry identifier (UUID) from DID '{0}'")]
    IdentifierExtraction(DID),
    #[error("no key store entry for DID '{0}' — cannot sign the new log entry")]
    KeyStoreMiss(DID),
    #[error(transparent)]
    KeyStore(#[from] KeyStoreError),
    #[error(transparent)]
    WriteLog(#[from] WriteLogError),
    #[error(
        "DID log saved locally, but registry upload failed: {source} — retry manually with the file at {}", path.display()
    )]
    PublishFailed {
        #[source]
        source: SwiyuError,
        path: PathBuf,
    },
    #[error(
        "registry upload of the new log entry failed: {source} — saved to fallback file {}; retry manually with this file", path.display()
    )]
    PublishFailedPending {
        #[source]
        source: SwiyuError,
        path: PathBuf,
    },
}

impl From<DIDLogUpdateError> for LogUpdateError {
    fn from(error: DIDLogUpdateError) -> Self {
        match error {
            DIDLogUpdateError::InvalidLog(source) => Self::InvalidEntry(source),
            error => Self::Entry(error),
        }
    }
}

struct PublishTarget {
    partner_id: String,
    registry_url: String,
    identifier: String,
}

impl PublishTarget {
    fn upload(&self, log: &str, connect: ConnectIdentifierRegistry) -> Result<(), SwiyuError> {
        let (client, token) = connect(&self.registry_url)?;
        block_on(client.publish_log_entry(
            &token,
            &self.partner_id,
            &self.identifier,
            log.trim_end(),
        ))?;
        Ok(())
    }
}

// An existing DID log that `did rotate` or `did deactivate` appends to, with its key store entry
// and the registry it is published to.
pub(super) struct LogUpdate {
    lines: Vec<String>,
    log: VerifiedDIDLog,
    source_path: Option<PathBuf>,
    // Where `save` wrote the log.
    written_to: Option<PathBuf>,
    key_store_entry: KeyStoreEntry,
    publish_target: Option<PublishTarget>,
    out: Option<PathBuf>,
    force: bool,
}

impl LogUpdate {
    // Checks the arguments and registry settings before anything is signed or
    // written, so a missing partner ID can't leave a local log the registry
    // never saw.
    pub(super) fn prepare(store: &KeyStore, args: LogUpdateArgs) -> Result<Self, LogUpdateError> {
        // With --did, the log is fetched over HTTPS and there is no local file
        // to append to. Combined with --no-publish and no --out, the new entry
        // would be discarded.
        if args.did.is_some() && args.out.is_none() && args.no_publish {
            return Err(LogUpdateError::NoTarget);
        }
        let registry_credentials = if args.no_publish {
            None
        } else {
            Some(require_registry_credentials(
                args.partner_id,
                args.registry_url,
                true,
            )?)
        };

        // Found only after the next key is saved, an unusable --out would leave a useless key file.
        if let Some(out) = &args.out {
            file::check_output(out, args.force).map_err(WriteLogError::from)?;
        }

        let loaded = PersistedDIDLog::load(DIDLogSource::from_args(store, args.did, args.input)?)?;
        let log = loaded.log.ok_or(LogUpdateError::EmptyLog)?;
        let did = log.did();
        if log.is_deactivated() {
            return Err(LogUpdateError::AlreadyDeactivated);
        }
        let publish_target = match registry_credentials {
            Some((partner_id, registry_url)) => {
                let identifier = did
                    .registry_identifier()
                    .ok_or_else(|| LogUpdateError::IdentifierExtraction(did.clone()))?
                    .to_string();
                Some(PublishTarget {
                    partner_id,
                    registry_url,
                    identifier,
                })
            }
            None => None,
        };
        let key_store_entry = store
            .lookup(did)?
            .ok_or_else(|| LogUpdateError::KeyStoreMiss(did.clone()))?;
        debug!("key store entry hash {}", key_store_entry.hash());

        Ok(Self {
            lines: loaded.raw_lines,
            log,
            source_path: loaded.source_path,
            written_to: None,
            key_store_entry,
            publish_target,
            out: args.out,
            force: args.force,
        })
    }

    pub(super) fn did(&self) -> &DID {
        self.log.did()
    }

    pub(super) fn key_store_entry(&self) -> &KeyStoreEntry {
        &self.key_store_entry
    }

    pub(super) fn out(&self) -> Option<&Path> {
        self.out.as_deref()
    }

    // The file the updated log is in, if `save` wrote one.
    pub(super) fn written_to(&self) -> Option<&Path> {
        self.written_to.as_deref()
    }

    pub(super) fn latest_entry(&self) -> &DIDLogEntry {
        self.log.latest_entry()
    }

    pub(super) fn is_pre_rotation_active(&self) -> bool {
        !self.log.next_key_hashes().is_empty()
    }

    // Every authorized key the DID has had so far, as multikeys.
    pub(super) fn used_multikeys(&self) -> Vec<String> {
        let mut multikeys = Vec::new();
        for entry in self.log.entries() {
            multikeys.extend_from_slice(entry.parameters().update_keys().unwrap_or_default());
        }
        multikeys
    }

    // With key pre-rotation, the next entry must announce a key the log has committed to.
    pub(super) fn check_prepared_key(&self, key: &Ed25519SigningKey) -> Result<(), LogUpdateError> {
        let multikey =
            PublicKeyMultibase::from_ed25519_bytes(key.verifying_key().as_bytes()).to_string();
        let hashes = self.log.next_key_hashes();
        if !hashes.contains(&derive_key_hash(&multikey)) {
            return Err(LogUpdateError::PreparedKeyNotCommitted {
                hashes: hashes.to_vec(),
            });
        }
        Ok(())
    }

    // Appends an entry that replaces keys, in memory only.
    pub(super) fn rotate_keys(
        &mut self,
        rotation: KeyRotation,
        signing_key: &Ed25519SigningKey,
    ) -> Result<(), LogUpdateError> {
        self.log.rotate_keys(rotation, signing_key)?;
        self.add_new_lines();
        Ok(())
    }

    // Appends the entry that deactivates the DID, in memory only. With key pre-rotation there is a
    // further entry before it.
    pub(super) fn deactivate(
        &mut self,
        signing_key: &Ed25519SigningKey,
    ) -> Result<(), LogUpdateError> {
        self.log.deactivate(signing_key)?;
        self.add_new_lines();
        Ok(())
    }

    fn add_new_lines(&mut self) {
        for entry in &self.log.entries()[self.lines.len()..] {
            debug!("new versionId: {}", entry.version_id());
            self.lines.push(entry.to_string());
        }
    }

    fn text(&self) -> String {
        let mut text = String::new();
        for line in &self.lines {
            text.push_str(line);
            text.push('\n');
        }
        text
    }

    // Writes the extended log back to the input file, to --out, or nowhere for --did without
    // --out.
    pub(super) fn save(&mut self) -> Result<(), LogUpdateError> {
        self.written_to = file::write_log(
            &self.text(),
            self.source_path.as_deref(),
            self.out.as_deref(),
            self.force,
        )?;
        match &self.written_to {
            Some(path) => debug!("wrote updated DID log to {}", path.display()),
            None => debug!("no local log file written; persistence relies on registry publish"),
        }
        Ok(())
    }

    // Publishes the extended log unless --no-publish was given; returns the
    // URL it is served at. If the upload fails and the log exists nowhere
    // else, it is saved to a fallback file for a manual retry.
    pub(super) fn publish(
        &self,
        connect: ConnectIdentifierRegistry,
    ) -> Result<Option<String>, LogUpdateError> {
        let Some(target) = &self.publish_target else {
            return Ok(None);
        };
        debug!("publishing updated DID log to registry");
        let text = self.text();
        if let Err(source) = target.upload(&text, connect) {
            return Err(match &self.written_to {
                Some(path) => LogUpdateError::PublishFailed {
                    source,
                    path: path.clone(),
                },
                None => LogUpdateError::PublishFailedPending {
                    source,
                    path: file::write_pending_log(&text)?,
                },
            });
        }
        Ok(Some(self.did().log_url()))
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::create_did;
    use super::*;
    use std::fs;
    use std::str::FromStr;

    fn store_and_log_path() -> (tempfile::TempDir, KeyStore, PathBuf) {
        let directory = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(&directory.path().join("keys")).unwrap();
        let log_path = directory.path().join("did.jsonl");
        (directory, store, log_path)
    }

    fn local_args(log_path: &Path) -> LogUpdateArgs {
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
    fn update_that_would_be_discarded_is_refused() {
        let (_directory, store, log_path) = store_and_log_path();
        let args = LogUpdateArgs {
            did: Some(
                DIDTarget::from_str(
                    "did:webvh:QmAbc123xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:example.com",
                )
                .unwrap(),
            ),
            input: None,
            ..local_args(&log_path)
        };
        assert!(matches!(
            LogUpdate::prepare(&store, args),
            Err(LogUpdateError::NoTarget)
        ));
    }

    #[test]
    fn publishing_needs_a_registry_url() {
        let (_directory, store, log_path) = store_and_log_path();
        let args = LogUpdateArgs {
            no_publish: false,
            partner_id: Some("partner".into()),
            ..local_args(&log_path)
        };
        assert!(matches!(
            LogUpdate::prepare(&store, args),
            Err(LogUpdateError::RegistryArgs(
                RegistryArgsError::RegistryUrlMissing {
                    no_publish_possible: true
                }
            ))
        ));
    }

    #[test]
    fn empty_log_cannot_be_updated() {
        let (_directory, store, log_path) = store_and_log_path();
        fs::write(&log_path, "").unwrap();
        assert!(matches!(
            LogUpdate::prepare(&store, local_args(&log_path)),
            Err(LogUpdateError::EmptyLog)
        ));
    }

    #[test]
    fn log_of_a_did_without_keys_cannot_be_updated() {
        let (directory, store, log_path) = store_and_log_path();
        create_did(&store, &log_path);
        let other_store = KeyStore::open_or_create(&directory.path().join("other")).unwrap();
        assert!(matches!(
            LogUpdate::prepare(&other_store, local_args(&log_path)),
            Err(LogUpdateError::KeyStoreMiss(_))
        ));
    }
}
