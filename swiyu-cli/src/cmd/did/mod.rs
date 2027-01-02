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

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey as Ed25519SigningKey;
use p256::ecdsa::{SigningKey as EcdsaSigningKey, VerifyingKey as EcdsaVerifyingKey};
use tracing::debug;

use swiyu_core::did::DID;
use swiyu_core::diddoc::{DIDDoc, PublicKeyMultibase, VerificationRelationship};
use swiyu_core::didlog::{
    DIDLogEntry, DIDLogUpdateError, DIDLogVerifyError, DocumentError, KeyRotation, VerifiedDIDLog,
    derive_key_hash,
};
use swiyu_core::jws::VerifyingKey;

use crate::cmd::didlog::{DIDLogSource, LogError, PersistedDIDLog};
use crate::cmd::file::{self, OutputError, WriteLogError};
use crate::cmd::{block_on, warn_about_unfinished_versions};
use crate::crypto::{
    CryptoError, generate_ecdsa_key_pair, generate_eddsa_key_pair, read_private_key_ecdsa,
    read_private_key_eddsa,
};
use crate::keystore::{
    DIDTarget, KeyRole, KeyStore, KeyStoreEntry, KeyStoreError, StagedKeys, UnfinishedState,
};
use crate::swiyu::{ConnectIdentifierRegistry, SwiyuError};
use crate::terminal;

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

// The file given with `--<role>-key` does not hold a usable key.
#[derive(Debug, thiserror::Error)]
#[error("--{role}-key: {source}")]
pub struct KeyImportError {
    role: KeyRole,
    #[source]
    source: CryptoError,
}

// A new Ed25519 key for `role`: read from `pem_file`, or generated if none is given.
pub(super) fn new_eddsa_key(
    role: KeyRole,
    pem_file: Option<&Path>,
) -> Result<Ed25519SigningKey, KeyImportError> {
    match pem_file {
        Some(path) => {
            debug!("importing {role} Ed25519 key from {}", path.display());
            read_private_key_eddsa(path).map_err(|source| KeyImportError { role, source })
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
) -> Result<EcdsaSigningKey, KeyImportError> {
    match pem_file {
        Some(path) => {
            debug!("importing {role} P-256 key from {}", path.display());
            read_private_key_ecdsa(path).map_err(|source| KeyImportError { role, source })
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
    #[error(
        "the DID uses key pre-rotation: pass the prepared private key with --authorized-key (a key generated now would not match the published hash)"
    )]
    PreparedKeyMissing,
    #[error(
        "--authorized-key: the key does not match the hashes the DID log published for its next key ({})", hashes.join(", ")
    )]
    PreparedKeyNotCommitted { hashes: Vec<String> },
    #[error(
        "the latest {role} key in the key store is not the one the DID log names; if the log is current, replace the key with --role {role}"
    )]
    KeptKeyNotInLog { role: KeyRole },
    #[error(transparent)]
    Document(#[from] DocumentError),
    #[error("the DID log would not be valid with the new entry, nothing was written: {0}")]
    InvalidEntry(#[source] DIDLogVerifyError),
    #[error(transparent)]
    Entry(DIDLogUpdateError),
    #[error("DID is already deactivated (latest entry's parameters.deactivated == true)")]
    AlreadyDeactivated,
    #[error("cannot extract registry identifier (UUID) from DID '{0}'")]
    IdentifierExtraction(DID),
    #[error("no key store entry for DID '{0}' — cannot sign the new log entry")]
    KeyStoreMiss(DID),
    #[error(transparent)]
    KeyStore(#[from] KeyStoreError),
    #[error(transparent)]
    WriteLog(#[from] OutputError),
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
    #[error(
        "registry upload of the new log entry failed: {source}; the fallback file could not be written either: {save_error} — the DID log with the new entry was printed instead: save it to a file, one entry per line, and retry manually with this file"
    )]
    PublishFailedPrinted {
        #[source]
        source: SwiyuError,
        save_error: WriteLogError,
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
        block_on(client.publish_log(&token, &self.partner_id, &self.identifier, log.trim_end()))?;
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
    // Where the log goes if the upload fails and it is in no other file.
    fallback_directory: PathBuf,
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
            file::check_output(out, args.force)?;
        }

        let loaded = PersistedDIDLog::load(DIDLogSource::from_args(store, args.did, args.input)?)?;
        let log = loaded.log.ok_or(LogError::Empty)?;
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
        finish_interrupted_rotation(&key_store_entry, &log)?;
        warn_about_unfinished_versions(&key_store_entry.newer_unfinished_versions()?);

        Ok(Self {
            lines: loaded.raw_lines,
            log,
            source_path: loaded.source_path,
            written_to: None,
            key_store_entry,
            publish_target,
            out: args.out,
            force: args.force,
            // The current directory. Empty, so that messages show the bare file name.
            fallback_directory: PathBuf::new(),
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

    // A key that is kept must be the one the log names. Otherwise the new key store version would
    // hold a key that is not in use, e.g. because the one that is in use was lost.
    pub(super) fn check_kept_key(
        &self,
        role: KeyRole,
        key: &EcdsaVerifyingKey,
    ) -> Result<(), LogUpdateError> {
        let Some(relationship) = role.relationship() else {
            return Ok(());
        };
        if names_key(&self.log.did_doc()?, relationship, key) {
            Ok(())
        } else {
            Err(LogUpdateError::KeptKeyNotInLog { role })
        }
    }

    // With key pre-rotation, the next entry must announce a key the log has committed to.
    pub(super) fn check_prepared_key(&self, key: &Ed25519SigningKey) -> Result<(), LogUpdateError> {
        let multikey = PublicKeyMultibase::from(&key.verifying_key()).to_string();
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
    // else, it is saved to a fallback file for a manual retry, or printed if that fails too.
    pub(super) fn publish(
        &self,
        connect: ConnectIdentifierRegistry,
    ) -> Result<Option<String>, LogUpdateError> {
        self.publish_or_save(connect, &mut io::stdout().lock())
    }

    fn publish_or_save(
        &self,
        connect: ConnectIdentifierRegistry,
        output: &mut impl Write,
    ) -> Result<Option<String>, LogUpdateError> {
        let Some(target) = &self.publish_target else {
            return Ok(None);
        };
        debug!("publishing updated DID log to registry");
        let text = self.text();
        if let Err(source) = target.upload(&text, connect) {
            if let Some(path) = &self.written_to {
                return Err(LogUpdateError::PublishFailed {
                    source,
                    path: path.clone(),
                });
            }
            return Err(
                match file::write_pending_log(&self.fallback_directory, &text) {
                    Ok(path) => LogUpdateError::PublishFailedPending { source, path },
                    Err(save_error) => {
                        print_log(&text, output);
                        LogUpdateError::PublishFailedPrinted { source, save_error }
                    }
                },
            );
        }
        Ok(Some(self.did().log_url()))
    }
}

// The log was written, but its keys were not put in place: the program was killed in between, or
// the last step failed. Whether the log was written can only be told from the log.
fn finish_interrupted_rotation(
    entry: &KeyStoreEntry,
    log: &VerifiedDIDLog,
) -> Result<(), LogUpdateError> {
    for version in entry.unfinished_versions()? {
        if version.state == UnfinishedState::Pending && names_all_keys(log, &version.load()?)? {
            let number = entry.finish_version(&version)?;
            eprintln!(
                "note: finished an interrupted rotation: the keys this DID log names are now key store version {number}"
            );
        }
    }
    Ok(())
}

fn names_all_keys(log: &VerifiedDIDLog, keys: &StagedKeys) -> Result<bool, DocumentError> {
    let authorized = PublicKeyMultibase::from(&keys.authorized_public_key()).to_string();
    let document = log.did_doc()?;
    Ok(log.update_keys().contains(&authorized)
        && names_key(
            &document,
            VerificationRelationship::Authentication,
            &keys.authentication_public_key(),
        )
        && names_key(
            &document,
            VerificationRelationship::AssertionMethod,
            &keys.assertion_public_key(),
        ))
}

fn names_key(
    document: &DIDDoc,
    relationship: VerificationRelationship,
    key: &EcdsaVerifyingKey,
) -> bool {
    let key = VerifyingKey::EcdsaP256(*key);
    document
        .methods_for(relationship)
        .into_iter()
        .any(|method| VerifyingKey::try_from(method).is_ok_and(|named| named == key))
}

// The last way to hand over a log that could not be saved, so a closed stdout must not stop it.
fn print_log(log: &str, output: &mut impl Write) {
    let log = terminal::escape_lines(log);
    let printed = output
        .write_all(log.as_bytes())
        .and_then(|()| output.flush());
    if printed.is_err() {
        eprint!("{log}");
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{
        connect_mock, local_update_args, mock_registry, publishing_update_args, store_and_log_path,
        store_with_did, uploaded_log,
    };
    use super::*;
    use std::fs;
    use std::str::FromStr;
    use swiyu_core::didlog::DIDLog;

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
            ..local_update_args(&log_path)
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
            ..local_update_args(&log_path)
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
            LogUpdate::prepare(&store, local_update_args(&log_path)),
            Err(LogUpdateError::Load(LogError::Empty))
        ));
    }

    #[test]
    fn log_of_a_did_without_keys_cannot_be_updated() {
        let (directory, _store, log_path) = store_with_did();
        let other_store = KeyStore::open_or_create(&directory.path().join("other")).unwrap();
        assert!(matches!(
            LogUpdate::prepare(&other_store, local_update_args(&log_path)),
            Err(LogUpdateError::KeyStoreMiss(_))
        ));
    }

    #[test]
    fn a_log_that_is_in_no_file_is_kept_if_the_upload_fails() {
        let (directory, store, log_path) = store_with_did();
        let server = mock_registry(500);
        let args = publishing_update_args(&log_path, server.uri());
        let mut update = LogUpdate::prepare(&store, args).unwrap();
        // As if the log had been fetched with --did, which needs HTTPS.
        update.source_path = None;
        update.fallback_directory = directory.path().to_path_buf();
        let signing_key = update
            .key_store_entry()
            .load_eddsa(KeyRole::Authorized, None)
            .unwrap();
        update.deactivate(&signing_key).unwrap();
        update.save().unwrap();

        let Err(LogUpdateError::PublishFailedPending { path, .. }) = update.publish(connect_mock)
        else {
            panic!("the upload must fail and name the fallback file");
        };

        assert_eq!(path, directory.path().join("did-pending-1.jsonl"));
        let kept = fs::read_to_string(&path).unwrap();
        assert_eq!(kept.trim_end(), uploaded_log(&server));
        let log = kept
            .parse::<DIDLog>()
            .unwrap()
            .verify(update.did())
            .unwrap();
        assert!(log.is_deactivated());
    }

    #[test]
    fn log_is_printed_if_neither_the_upload_nor_the_fallback_file_works() {
        let (_directory, store, log_path) = store_with_did();
        let server = mock_registry(503);
        let args = publishing_update_args(&log_path, server.uri());
        let mut update = LogUpdate::prepare(&store, args).unwrap();
        update.source_path = None;
        // A file in place of the directory: nothing can be created in it, not even by root.
        update.fallback_directory = log_path;
        let signing_key = update
            .key_store_entry()
            .load_eddsa(KeyRole::Authorized, None)
            .unwrap();
        update.deactivate(&signing_key).unwrap();
        update.save().unwrap();
        let mut output = Vec::new();

        let error = update
            .publish_or_save(connect_mock, &mut output)
            .unwrap_err();

        assert!(
            matches!(error, LogUpdateError::PublishFailedPrinted { .. }),
            "{error:?}"
        );
        let message = error.to_string();
        assert!(message.contains("503"), "{message}");
        assert!(message.contains("did-pending-1.jsonl"), "{message}");
        let printed = String::from_utf8(output).unwrap();
        assert_eq!(printed, update.text());
        assert_eq!(printed.lines().count(), 2);
    }
}
