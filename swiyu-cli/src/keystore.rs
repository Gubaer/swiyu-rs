//! Persistent storage of key pairs for DIDs managed by `swiyu-cli`.
//!
//! Each DID gets its own subdirectory under a configurable root (default `~/.swiyu-cli/keys`).
//! The subdirectory name is the first 12 hex characters of the BLAKE3 hash of the DID string,
//! which serves as a short, stable handle that users can type on the command line instead of
//! the full DID.
//!
//! Within each DID subdirectory, key pairs are stored in numbered snapshot directories
//! (`0001/`, `0002/`, …) whose number matches the sequence number that prefixes the
//! `versionId` of the corresponding DID log entry. Each snapshot is a full set of all three
//! active key pairs — not a delta — so the latest snapshot always contains the complete
//! current key material without requiring history traversal. Older snapshots are retained for
//! verifying past signatures.
//!
//! Keys are never inserted directly through this module's public API. They are created as a
//! side effect of DID operations (`generate`/`commit`, `update`) and can only be read or
//! exported afterwards.

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use swiyu_core::did::{DID, DIDError};
use tempfile::TempDir;
use thiserror::Error;
use tracing::debug;

use ed25519_dalek::SigningKey as Ed25519SigningKey;
use ed25519_dalek::VerifyingKey as Ed25519VerifyingKey;
use p256::ecdsa::{SigningKey as EcdsaSigningKey, VerifyingKey as EcdsaVerifyingKey};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::atomic_file;
use crate::crypto::{
    CryptoError, generate_ecdsa_key_pair, generate_eddsa_key_pair, parse_private_key_ecdsa,
    parse_private_key_eddsa, read_private_key_ecdsa, read_private_key_eddsa,
    write_private_key_ecdsa, write_private_key_eddsa, write_public_key_ecdsa,
    write_public_key_eddsa,
};

// Holds the DID of an entry, in the directory of the entry.
const DID_FILE: &str = "did.txt";

// Between the number and a random suffix in the directory names of pending versions, e.g.
// `0002.pending-Ab12Cd`.
const PENDING_MARKER: &str = ".pending-";

#[derive(Debug, Error)]
pub enum KeyStoreError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("entry '{0}' already exists")]
    AlreadyExists(String),
    #[error("entry '{0}' not found")]
    NotFound(String),
    /// The subdirectory exists but `did.txt` contains a different DID — hash collision or
    /// corruption.
    #[error("entry '{0}': did.txt contains a different DID")]
    Mismatch(String),
    #[error("entry '{hash}': did.txt does not hold a valid DID: {source}")]
    InvalidDid {
        hash: String,
        #[source]
        source: DIDError,
    },
    #[error("home directory not found")]
    HomeDirNotFound,
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
}

pub type KeyStoreResult<T> = Result<T, KeyStoreError>;

pub use swiyu_core::KeyRole;

/// Key pairs generated or imported for a DID, held in memory until the full DID is known.
#[derive(ZeroizeOnDrop)]
pub struct StagedKeys {
    authorized_signing: Ed25519SigningKey,
    #[zeroize(skip)]
    authorized_verifying: Ed25519VerifyingKey,
    authentication_signing: EcdsaSigningKey,
    #[zeroize(skip)]
    authentication_verifying: EcdsaVerifyingKey,
    assertion_signing: EcdsaSigningKey,
    #[zeroize(skip)]
    assertion_verifying: EcdsaVerifyingKey,
}

impl StagedKeys {
    /// Generates a fresh key pair for each of the three roles.
    pub fn generate() -> Self {
        Self::from_parts(
            generate_eddsa_key_pair().0,
            generate_ecdsa_key_pair().0,
            generate_ecdsa_key_pair().0,
        )
    }

    /// Assembles `StagedKeys` from three signing keys; public keys are derived automatically.
    pub fn from_parts(
        authorized_signing: Ed25519SigningKey,
        authentication_signing: EcdsaSigningKey,
        assertion_signing: EcdsaSigningKey,
    ) -> Self {
        let authorized_verifying = authorized_signing.verifying_key();
        let authentication_verifying = *authentication_signing.verifying_key();
        let assertion_verifying = *assertion_signing.verifying_key();
        Self {
            authorized_signing,
            authorized_verifying,
            authentication_signing,
            authentication_verifying,
            assertion_signing,
            assertion_verifying,
        }
    }

    fn read_from(directory: &Path) -> KeyStoreResult<Self> {
        let path = |role| directory.join(key_file_name(role, true));
        Ok(Self::from_parts(
            read_private_key_eddsa(&path(KeyRole::Authorized))?,
            read_private_key_ecdsa(&path(KeyRole::Authentication))?,
            read_private_key_ecdsa(&path(KeyRole::Assertion))?,
        ))
    }

    fn write_to(&self, directory: &Path) -> KeyStoreResult<()> {
        let private = |role| directory.join(key_file_name(role, true));
        let public = |role| directory.join(key_file_name(role, false));
        write_private_key_eddsa(&self.authorized_signing, &private(KeyRole::Authorized))?;
        write_public_key_eddsa(&self.authorized_verifying, &public(KeyRole::Authorized))?;
        write_private_key_ecdsa(
            &self.authentication_signing,
            &private(KeyRole::Authentication),
        )?;
        write_public_key_ecdsa(
            &self.authentication_verifying,
            &public(KeyRole::Authentication),
        )?;
        write_private_key_ecdsa(&self.assertion_signing, &private(KeyRole::Assertion))?;
        write_public_key_ecdsa(&self.assertion_verifying, &public(KeyRole::Assertion))?;
        Ok(())
    }

    /// Borrows the authorized EdDSA signing key. Used by code paths that need
    /// the signer directly (e.g. proof construction shared with `update`).
    pub fn authorized_signing(&self) -> &Ed25519SigningKey {
        &self.authorized_signing
    }

    /// The `authorized` public key. It signs DID log entries.
    pub fn authorized_public_key(&self) -> Ed25519VerifyingKey {
        self.authorized_verifying
    }

    /// The `authentication` public key.
    pub fn authentication_public_key(&self) -> EcdsaVerifyingKey {
        self.authentication_verifying
    }

    /// The `assertion` public key. It signs verifiable credentials.
    pub fn assertion_public_key(&self) -> EcdsaVerifyingKey {
        self.assertion_verifying
    }
}

/// A single entry returned by [`KeyStore::list`].
pub struct KeyStoreListEntry {
    /// The 12-character BLAKE3 hex prefix that identifies this entry on disk.
    pub hash: String,
    /// The full DID string read from `did.txt`.
    pub did: String,
}

/// A resolved key store entry for a single DID, returned by [`KeyStore::commit`] and
/// [`KeyStore::lookup`].
///
/// Keys are loaded from disk on demand; constructing this type performs no I/O beyond what
/// the lookup itself already did.
#[derive(Debug, Clone)]
pub struct KeyStoreEntry {
    // BLAKE3 hex prefix of the DID; names the entry's directory on disk.
    hash: String,
    did: DID,
    // Holds `did.txt` and the numbered key snapshots (`0001/`, `0002/`, …).
    entry_dir: PathBuf,
}

impl KeyStoreEntry {
    /// The 12-character BLAKE3 hex prefix that identifies this entry on disk.
    pub fn hash(&self) -> &str {
        &self.hash
    }

    /// The DID this entry holds keys for.
    pub fn did(&self) -> &DID {
        &self.did
    }

    /// The highest complete version number. It corresponds to the sequence number prefix of the
    /// `versionId` in the DID log, unless an [unfinished version][Self::unfinished_versions] took
    /// that number.
    pub fn latest_version(&self) -> KeyStoreResult<u32> {
        self.all_versions()?
            .last()
            .copied()
            .ok_or_else(|| KeyStoreError::NotFound(self.hash.clone()))
    }

    /// The numbers of all complete versions, sorted ascending.
    pub fn all_versions(&self) -> KeyStoreResult<Vec<u32>> {
        let mut versions = Vec::new();
        for version in self.version_numbers()? {
            if is_complete(&self.snapshot_dir(version))? {
                versions.push(version);
            }
        }
        if versions.is_empty() {
            return Err(KeyStoreError::NotFound(self.hash.clone()));
        }
        Ok(versions)
    }

    /// The versions that are not used because writing them was interrupted, sorted by number.
    /// A DID log may name their keys, so they are never deleted.
    pub fn unfinished_versions(&self) -> KeyStoreResult<Vec<UnfinishedVersion>> {
        let mut unfinished = Vec::new();
        for entry in fs::read_dir(&self.entry_dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            let directory = entry.path();
            let (number, is_pending) = match name.split_once(PENDING_MARKER) {
                Some((number, _)) => (parse_version_number(number), true),
                None => (parse_version_number(name), false),
            };
            let Some(number) = number else {
                continue;
            };
            let state = match (is_pending, is_complete(&directory)?) {
                (true, true) => UnfinishedState::Pending,
                (true, false) => UnfinishedState::Abandoned,
                (false, false) => UnfinishedState::Incomplete,
                (false, true) => continue,
            };
            unfinished.push(UnfinishedVersion {
                number,
                directory,
                state,
            });
        }
        unfinished.sort_by(|a, b| a.directory.cmp(&b.directory));
        Ok(unfinished)
    }

    /// The [unfinished versions][Self::unfinished_versions] after the latest complete one. Unless
    /// they are all [`Abandoned`][UnfinishedState::Abandoned], the latest complete version may
    /// hold keys that are already replaced.
    pub fn newer_unfinished_versions(&self) -> KeyStoreResult<Vec<UnfinishedVersion>> {
        let latest = self.latest_version()?;
        let mut newer = self.unfinished_versions()?;
        newer.retain(|version| version.number > latest);
        Ok(newer)
    }

    // The numbers of all version directories, complete or not, sorted ascending.
    fn version_numbers(&self) -> KeyStoreResult<Vec<u32>> {
        let mut numbers = Vec::new();
        for entry in fs::read_dir(&self.entry_dir)? {
            let name = entry?.file_name();
            if let Some(number) = name.to_str().and_then(parse_version_number) {
                numbers.push(number);
            }
        }
        numbers.sort_unstable();
        Ok(numbers)
    }

    /// Returns the PEM content of the public key for `role` at `version` (latest if `None`).
    pub fn public_key_pem(&self, role: KeyRole, version: Option<u32>) -> KeyStoreResult<String> {
        Ok(self.read_pem(role, version, false)?.to_string())
    }

    /// Copies the public key for `role` at `version` (latest if `None`) to `dest` in PEM format.
    pub fn export_public_key(
        &self,
        role: KeyRole,
        version: Option<u32>,
        dest: &Path,
    ) -> KeyStoreResult<()> {
        let pem = self.public_key_pem(role, version)?;
        fs::write(dest, pem.as_bytes())?;
        Ok(())
    }

    /// Copies the private key for `role` at `version` (latest if `None`) to `dest` in PEM
    /// format. On Unix `dest` is created with mode 0600 (owner read/write only).
    pub fn export_private_key(
        &self,
        role: KeyRole,
        version: Option<u32>,
        dest: &Path,
    ) -> KeyStoreResult<()> {
        let pem = self.read_pem(role, version, true)?;
        atomic_file::write(dest, pem.as_bytes())?;
        Ok(())
    }

    /// Loads the Ed25519 private signing key for `role` at `version` (latest if `None`).
    pub fn load_eddsa(
        &self,
        role: KeyRole,
        version: Option<u32>,
    ) -> KeyStoreResult<Ed25519SigningKey> {
        let pem = self.read_pem(role, version, true)?;
        Ok(parse_private_key_eddsa(&pem)?)
    }

    /// Loads the P-256 ECDSA private signing key for `role` at `version` (latest if `None`).
    pub fn load_ecdsa(
        &self,
        role: KeyRole,
        version: Option<u32>,
    ) -> KeyStoreResult<EcdsaSigningKey> {
        let pem = self.read_pem(role, version, true)?;
        Ok(parse_private_key_ecdsa(&pem)?)
    }

    /// Writes a new version with `staged` and returns its version number.
    ///
    /// Use [`prepare_version`][Self::prepare_version] instead if a DID log is written that names
    /// the new keys.
    pub fn add_version(&self, staged: StagedKeys) -> KeyStoreResult<u32> {
        self.prepare_version(staged)?.put_in_place()
    }

    /// Writes `staged` to disk without making it a version yet. Takes ownership of `staged` so
    /// the in-memory private keys are dropped immediately after the files are written.
    pub fn prepare_version(&self, staged: StagedKeys) -> KeyStoreResult<PendingVersion> {
        let prefix = format!("{:04}{PENDING_MARKER}", self.next_version()?);
        let directory = tempfile::Builder::new()
            .prefix(&prefix)
            .tempdir_in(&self.entry_dir)?;
        staged.write_to(directory.path())?;
        atomic_file::sync_directory(&self.entry_dir);
        debug!("wrote new keys to {}", directory.path().display());
        Ok(PendingVersion {
            entry: self.clone(),
            directory,
        })
    }

    /// Makes an [unfinished version][Self::unfinished_versions] the latest version and returns its
    /// new number. For a complete one whose keys the DID log names.
    pub fn finish_version(&self, version: &UnfinishedVersion) -> KeyStoreResult<u32> {
        self.put_in_place(&version.directory)
    }

    fn put_in_place(&self, directory: &Path) -> KeyStoreResult<u32> {
        let version = self.next_version()?;
        atomic_file::rename_directory(directory, &self.snapshot_dir(version))?;
        debug!("put key store version {version} in place");
        Ok(version)
    }

    // One above the highest number in use, be that version complete or not, so that no existing
    // directory is written to.
    fn next_version(&self) -> KeyStoreResult<u32> {
        Ok(self.version_numbers()?.last().copied().unwrap_or(0) + 1)
    }

    fn read_pem(
        &self,
        role: KeyRole,
        version: Option<u32>,
        private: bool,
    ) -> KeyStoreResult<Zeroizing<String>> {
        let path = self.key_path(self.resolve_version(version)?, role, private);
        if !path.exists() {
            return Err(KeyStoreError::NotFound(self.hash.clone()));
        }
        Ok(Zeroizing::new(fs::read_to_string(path)?))
    }

    fn resolve_version(&self, version: Option<u32>) -> KeyStoreResult<u32> {
        match version {
            Some(v) => Ok(v),
            None => self.latest_version(),
        }
    }

    fn snapshot_dir(&self, version: u32) -> PathBuf {
        self.entry_dir.join(format!("{version:04}"))
    }

    fn key_path(&self, version: u32, role: KeyRole, private: bool) -> PathBuf {
        self.snapshot_dir(version)
            .join(key_file_name(role, private))
    }
}

// Whether none of the key files is missing or empty. A crash can leave an empty file.
fn is_complete(directory: &Path) -> KeyStoreResult<bool> {
    for role in KeyRole::ALL {
        for private in [true, false] {
            match fs::metadata(directory.join(key_file_name(role, private))) {
                Ok(metadata) if metadata.len() > 0 => {}
                Ok(_) => return Ok(false),
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
                Err(error) => return Err(error.into()),
            }
        }
    }
    Ok(true)
}

fn key_file_name(role: KeyRole, private: bool) -> String {
    let visibility = if private { "private" } else { "public" };
    format!("{role}-{visibility}.pem")
}

fn parse_version_number(name: &str) -> Option<u32> {
    if name.len() == 4 && name.chars().all(|c| c.is_ascii_digit()) {
        name.parse().ok()
    } else {
        None
    }
}

/// A version whose keys are not used, see [`KeyStoreEntry::unfinished_versions`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnfinishedVersion {
    /// The version number the keys were meant for.
    pub number: u32,
    /// The directory with the keys that were written.
    pub directory: PathBuf,
    /// How far writing it got.
    pub state: UnfinishedState,
}

/// How far writing an [`UnfinishedVersion`] got, and thus whether a DID log may name its keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnfinishedState {
    /// It was interrupted before all keys were saved. The DID log is written later, so none names
    /// these keys.
    Abandoned,
    /// All keys are there, and a DID log may name them. Only the last step is missing, see
    /// [`KeyStoreEntry::finish_version`].
    Pending,
    /// A numbered version with missing or empty key files. Earlier releases wrote the DID log
    /// first, so a log may name its keys.
    Incomplete,
}

impl UnfinishedVersion {
    /// Loads the keys. Fails if one is missing.
    pub fn load(&self) -> KeyStoreResult<StagedKeys> {
        StagedKeys::read_from(&self.directory)
    }
}

/// New keys that are safely on disk, but not a version of the key store yet, returned by
/// [`KeyStoreEntry::prepare_version`].
///
/// For a DID log that names new keys: prepare the version, write the log, call
/// [`keep`][Self::keep], then [`put_in_place`][Self::put_in_place]. Whatever fails, the keys of
/// every log exist. Without `keep`, the keys are deleted when this value is dropped.
#[derive(Debug)]
pub struct PendingVersion {
    entry: KeyStoreEntry,
    directory: TempDir,
}

impl PendingVersion {
    /// The directory with the keys.
    pub fn directory(&self) -> &Path {
        self.directory.path()
    }

    /// Keeps the keys from now on, whatever happens. Call it as soon as a DID log may name them.
    pub fn keep(&mut self) {
        self.directory.disable_cleanup(true);
    }

    /// Makes the keys the latest version and returns its number.
    pub fn put_in_place(&self) -> KeyStoreResult<u32> {
        self.entry.put_in_place(self.directory.path())
    }
}

/// Persists key pairs for generated DIDs on disk.
#[derive(Debug)]
pub struct KeyStore {
    root: PathBuf,
}

impl KeyStore {
    /// Opens an existing key store at `root`. Fails if the directory does not exist.
    pub fn open(root: &Path) -> KeyStoreResult<Self> {
        if !root.is_dir() {
            return Err(KeyStoreError::Io(io::Error::new(
                io::ErrorKind::NotFound,
                format!("key store directory '{}' does not exist", root.display()),
            )));
        }
        debug!("opened key store at {}", root.display());
        Ok(Self {
            root: root.to_path_buf(),
        })
    }

    /// Opens the key store at `root`, creating the root directory if it does not exist.
    pub fn open_or_create(root: &Path) -> KeyStoreResult<Self> {
        fs::create_dir_all(root)?;
        debug!("opened key store at {}", root.display());
        Ok(Self {
            root: root.to_path_buf(),
        })
    }

    /// Opens the default key store at `~/.swiyu-cli/keys`, creating it if necessary.
    pub fn open_default() -> KeyStoreResult<Self> {
        let root = dirs::home_dir()
            .ok_or(KeyStoreError::HomeDirNotFound)?
            .join(".swiyu-cli")
            .join("keys");
        debug!("resolved default key store path: {}", root.display());
        Self::open_or_create(&root)
    }

    /// Writes the staged key pairs to disk for `did` and records `did.txt`.
    ///
    /// Takes ownership of `staged` so that the in-memory private keys are dropped
    /// immediately after the files are written.
    ///
    /// The keys are written into a `0001/` snapshot subdirectory under the entry directory
    /// derived from `did`.
    ///
    /// Call it before the DID log is written, so that the keys of every log exist. If it fails,
    /// nothing is left in the key store.
    ///
    /// # Errors
    ///
    /// Returns [`KeyStoreError::AlreadyExists`] if an entry for this DID already exists.
    pub fn commit(&self, staged: StagedKeys, did: &DID) -> KeyStoreResult<KeyStoreEntry> {
        let did_str = did.to_string();
        let hash = did_to_hash(&did_str);
        let entry_dir = self.root.join(&hash);

        if entry_dir.exists() {
            return Err(KeyStoreError::AlreadyExists(hash));
        }

        debug!("committing keys for DID '{}' (hash: {})", did_str, hash);
        let entry = KeyStoreEntry {
            hash,
            did: did.clone(),
            entry_dir,
        };
        atomic_file::create_directory(&entry.entry_dir)?;
        // The DID comes last: an entry without it is not listed.
        let written = entry.add_version(staged).and_then(|_| {
            atomic_file::write(&entry.entry_dir.join(DID_FILE), did_str.as_bytes())?;
            Ok(())
        });
        if let Err(error) = written {
            // Reported is what went wrong first, not that the rest could not be removed.
            let _ = fs::remove_dir_all(&entry.entry_dir);
            return Err(error);
        }
        Ok(entry)
    }

    /// Looks up the entry for `did`. Returns `Ok(None)` if no entry exists.
    ///
    /// Reads `did.txt` and verifies it matches `did` before returning the entry.
    ///
    /// # Errors
    ///
    /// Returns [`KeyStoreError::Mismatch`] if the subdirectory exists but `did.txt` holds a
    /// different DID (hash collision or corruption).
    pub fn lookup(&self, did: &DID) -> KeyStoreResult<Option<KeyStoreEntry>> {
        let did_str = did.to_string();
        let hash = did_to_hash(&did_str);
        debug!("looking up key store entry for DID '{}'", did_str);
        let entry_dir = self.root.join(&hash);

        if !entry_dir.exists() {
            return Ok(None);
        }

        let stored = fs::read_to_string(entry_dir.join(DID_FILE))?
            .trim()
            .to_string();
        if stored != did_str {
            return Err(KeyStoreError::Mismatch(hash));
        }

        Ok(Some(KeyStoreEntry {
            hash,
            did: did.clone(),
            entry_dir,
        }))
    }

    /// Looks up the entry by its 12-character BLAKE3 hash. Returns `Ok(None)` if no entry
    /// exists.
    pub fn lookup_by_hash(&self, hash: &str) -> KeyStoreResult<Option<KeyStoreEntry>> {
        debug!("looking up key store entry by hash '{}'", hash);
        let entry_dir = self.root.join(hash);

        if !entry_dir.exists() {
            return Ok(None);
        }

        let stored = fs::read_to_string(entry_dir.join(DID_FILE))?;
        let did = DID::from_str(stored.trim()).map_err(|source| KeyStoreError::InvalidDid {
            hash: hash.to_string(),
            source,
        })?;
        Ok(Some(KeyStoreEntry {
            hash: hash.to_string(),
            did,
            entry_dir,
        }))
    }

    /// The DID `target` names. A DID is returned as it is, even without a key
    /// store entry (e.g. an issuer DID looked up at the trust registry); a hash
    /// must name an existing entry.
    pub fn resolve_did(&self, target: &DIDTarget) -> KeyStoreResult<DID> {
        match target {
            DIDTarget::Did(did) => Ok(did.clone()),
            DIDTarget::Hash(_) => Ok(self.lookup_target(target)?.did),
        }
    }

    /// The key store entry `target` names; it must exist.
    pub fn lookup_target(&self, target: &DIDTarget) -> KeyStoreResult<KeyStoreEntry> {
        debug!("resolving '{target}' via the key store");
        let entry = match target {
            DIDTarget::Hash(hash) => self.lookup_by_hash(hash)?,
            DIDTarget::Did(did) => self.lookup(did)?,
        };
        entry.ok_or_else(|| KeyStoreError::NotFound(target.to_string()))
    }

    /// Removes the entry for `did` and all its contents.
    ///
    /// # Errors
    ///
    /// Returns [`KeyStoreError::NotFound`] if no entry exists.
    pub fn remove(&self, did: &DID) -> KeyStoreResult<()> {
        let hash = did_to_hash(&did.to_string());
        let entry_dir = self.root.join(&hash);

        if !entry_dir.exists() {
            return Err(KeyStoreError::NotFound(hash));
        }

        fs::remove_dir_all(entry_dir)?;
        Ok(())
    }

    /// Returns `true` if an entry for `did` exists in the key store.
    pub fn exists(&self, did: &DID) -> bool {
        self.root.join(did_to_hash(&did.to_string())).exists()
    }

    /// Returns all entries in the key store, sorted by hash.
    pub fn list(&self) -> KeyStoreResult<Vec<KeyStoreListEntry>> {
        let mut entries: Vec<KeyStoreListEntry> = fs::read_dir(&self.root)?
            .filter_map(|e| e.ok())
            .filter_map(|e| {
                if !e.path().is_dir() {
                    return None;
                }
                let hash = e.file_name().to_string_lossy().into_owned();
                let did = fs::read_to_string(e.path().join(DID_FILE))
                    .ok()?
                    .trim()
                    .to_string();
                Some(KeyStoreListEntry { hash, did })
            })
            .collect();
        entries.sort_by(|a, b| a.hash.cmp(&b.hash));
        Ok(entries)
    }
}

const HASH_LEN: usize = 12;

/// Whether `text` has the form of a key store entry hash: 12 hex characters.
pub fn is_entry_hash(text: &str) -> bool {
    text.len() == HASH_LEN && text.chars().all(|c| c.is_ascii_hexdigit())
}

/// A DID given on the command line, either directly or as the hash of its key
/// store entry.
#[derive(Debug, Clone, PartialEq)]
#[expect(clippy::upper_case_acronyms, reason = "DID is written in capitals")]
pub enum DIDTarget {
    Hash(String),
    Did(DID),
}

impl FromStr for DIDTarget {
    type Err = DIDError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if is_entry_hash(text) {
            Ok(Self::Hash(text.to_string()))
        } else {
            Ok(Self::Did(DID::from_str(text)?))
        }
    }
}

impl fmt::Display for DIDTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hash(hash) => f.write_str(hash),
            Self::Did(did) => write!(f, "{did}"),
        }
    }
}

fn did_to_hash(did: &str) -> String {
    let hash = blake3::hash(did.as_bytes());
    let hex = hash.to_hex();
    hex[..HASH_LEN].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_did() -> DID {
        DID::from_str("did:webvh:QmAbc123xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:example.com")
            .unwrap()
    }

    fn temp_store() -> (tempfile::TempDir, KeyStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(dir.path()).unwrap();
        (dir, store)
    }

    #[test]
    fn open_nonexistent_fails() {
        assert!(matches!(
            KeyStore::open(Path::new("/nonexistent/path/xyz")).unwrap_err(),
            KeyStoreError::Io(_)
        ));
    }

    #[test]
    fn open_or_create_creates_directory() {
        let dir = tempfile::tempdir().unwrap();
        let new_path = dir.path().join("keystore");
        KeyStore::open_or_create(&new_path).unwrap();
        assert!(new_path.is_dir());
    }

    #[test]
    fn commit_writes_expected_files() {
        let (_dir, store) = temp_store();
        let entry = store.commit(StagedKeys::generate(), &test_did()).unwrap();
        let snapshot = store.root.join(entry.hash()).join("0001");
        assert!(snapshot.join("authorized-private.pem").exists());
        assert!(snapshot.join("authorized-public.pem").exists());
        assert!(snapshot.join("authentication-private.pem").exists());
        assert!(snapshot.join("authentication-public.pem").exists());
        assert!(snapshot.join("assertion-private.pem").exists());
        assert!(snapshot.join("assertion-public.pem").exists());
        assert!(store.root.join(entry.hash()).join(DID_FILE).exists());
    }

    #[test]
    fn commit_twice_fails() {
        let (_dir, store) = temp_store();
        store.commit(StagedKeys::generate(), &test_did()).unwrap();
        assert!(matches!(
            store
                .commit(StagedKeys::generate(), &test_did())
                .unwrap_err(),
            KeyStoreError::AlreadyExists(_)
        ));
    }

    #[test]
    fn lookup_returns_none_for_unknown_did() {
        let (_dir, store) = temp_store();
        assert!(store.lookup(&test_did()).unwrap().is_none());
    }

    #[test]
    fn lookup_returns_entry_after_create() {
        let (_dir, store) = temp_store();
        store.commit(StagedKeys::generate(), &test_did()).unwrap();
        let entry = store.lookup(&test_did()).unwrap().unwrap();
        assert_eq!(entry.did(), &test_did());
    }

    #[test]
    fn lookup_by_hash_returns_entry() {
        let (_dir, store) = temp_store();
        let created = store.commit(StagedKeys::generate(), &test_did()).unwrap();
        let found = store.lookup_by_hash(created.hash()).unwrap().unwrap();
        assert_eq!(found.did(), &test_did());
        assert_eq!(found.hash(), created.hash());
    }

    #[test]
    fn lookup_by_hash_rejects_an_entry_without_a_valid_did() {
        let (_dir, store) = temp_store();
        let created = store.commit(StagedKeys::generate(), &test_did()).unwrap();
        fs::write(store.root.join(created.hash()).join(DID_FILE), "not a DID").unwrap();
        let error = store.lookup_by_hash(created.hash()).unwrap_err();
        assert!(matches!(error, KeyStoreError::InvalidDid { .. }), "{error}");
    }

    #[test]
    fn lookup_by_hash_returns_none_for_unknown_hash() {
        let (_dir, store) = temp_store();
        assert!(store.lookup_by_hash("000000000000").unwrap().is_none());
    }

    #[test]
    fn exists_returns_false_before_create() {
        let (_dir, store) = temp_store();
        assert!(!store.exists(&test_did()));
    }

    #[test]
    fn exists_returns_true_after_create() {
        let (_dir, store) = temp_store();
        store.commit(StagedKeys::generate(), &test_did()).unwrap();
        assert!(store.exists(&test_did()));
    }

    #[test]
    fn remove_deletes_entry() {
        let (_dir, store) = temp_store();
        store.commit(StagedKeys::generate(), &test_did()).unwrap();
        store.remove(&test_did()).unwrap();
        assert!(!store.exists(&test_did()));
    }

    #[test]
    fn remove_nonexistent_fails() {
        let (_dir, store) = temp_store();
        assert!(matches!(
            store.remove(&test_did()).unwrap_err(),
            KeyStoreError::NotFound(_)
        ));
    }

    #[test]
    fn list_returns_sorted_entries() {
        let (_dir, store) = temp_store();
        let did1 =
            DID::from_str("did:webvh:QmAbc123xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:example.com")
                .unwrap();
        let did2 = DID::from_str(
            "did:webvh:QmDef456xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:other.example.com",
        )
        .unwrap();
        store.commit(StagedKeys::generate(), &did1).unwrap();
        store.commit(StagedKeys::generate(), &did2).unwrap();
        let entries = store.list().unwrap();
        assert_eq!(entries.len(), 2);
        assert!(entries[0].hash <= entries[1].hash);
        let dids: Vec<&str> = entries.iter().map(|e| e.did.as_str()).collect();
        assert!(
            dids.contains(&"did:webvh:QmAbc123xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:example.com")
        );
        assert!(dids.contains(
            &"did:webvh:QmDef456xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:other.example.com"
        ));
    }

    #[test]
    fn latest_version_is_one_after_create() {
        let (_dir, store) = temp_store();
        let entry = store.commit(StagedKeys::generate(), &test_did()).unwrap();
        assert_eq!(entry.latest_version().unwrap(), 1);
    }

    #[test]
    fn all_versions_returns_sorted_list() {
        let (_dir, store) = temp_store();
        let entry = store.commit(StagedKeys::generate(), &test_did()).unwrap();
        entry.add_version(StagedKeys::generate()).unwrap();
        entry.add_version(StagedKeys::generate()).unwrap();
        assert_eq!(entry.all_versions().unwrap(), vec![1, 2, 3]);
    }

    #[test]
    fn public_key_pem_contains_public_key_header() {
        let (_dir, store) = temp_store();
        let entry = store.commit(StagedKeys::generate(), &test_did()).unwrap();
        for role in [
            KeyRole::Authorized,
            KeyRole::Authentication,
            KeyRole::Assertion,
        ] {
            let pem = entry.public_key_pem(role, None).unwrap();
            assert!(
                pem.contains("PUBLIC KEY"),
                "expected PUBLIC KEY header for {role:?}"
            );
        }
    }

    #[test]
    fn export_public_key_writes_pem_file() {
        let (dir, store) = temp_store();
        let entry = store.commit(StagedKeys::generate(), &test_did()).unwrap();
        let dest = dir.path().join("exported-public.pem");
        entry
            .export_public_key(KeyRole::Authorized, None, &dest)
            .unwrap();
        assert!(fs::read_to_string(&dest).unwrap().contains("PUBLIC KEY"));
    }

    #[test]
    fn export_private_key_writes_pem_file() {
        let (dir, store) = temp_store();
        let entry = store.commit(StagedKeys::generate(), &test_did()).unwrap();
        let dest = dir.path().join("exported-private.pem");
        entry
            .export_private_key(KeyRole::Authorized, None, &dest)
            .unwrap();
        assert!(fs::read_to_string(&dest).unwrap().contains("PRIVATE KEY"));
    }

    #[test]
    #[cfg(unix)]
    fn export_private_key_has_restricted_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, store) = temp_store();
        let entry = store.commit(StagedKeys::generate(), &test_did()).unwrap();
        let dest = dir.path().join("exported-private-perms.pem");
        entry
            .export_private_key(KeyRole::Authorized, None, &dest)
            .unwrap();
        let mode = fs::metadata(&dest).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn did_hash_is_twelve_lowercase_hex_chars() {
        let hash =
            did_to_hash("did:webvh:QmAbc123xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:example.com");
        assert_eq!(hash.len(), 12);
        assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn entry_hashes_are_recognised() {
        assert!(is_entry_hash(&did_to_hash(
            "did:webvh:QmAbc123xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:example.com"
        )));
        assert!(!is_entry_hash("abc123"));
        assert!(!is_entry_hash("did:webvh:abc"));
        assert!(!is_entry_hash("0123456789xy"));
    }

    #[test]
    fn a_target_is_a_hash_or_a_did() {
        assert_eq!(
            DIDTarget::from_str("0a1b2c3d4e5f").unwrap(),
            DIDTarget::Hash("0a1b2c3d4e5f".into())
        );
        assert_eq!(
            DIDTarget::from_str(&test_did().to_string()).unwrap(),
            DIDTarget::Did(test_did())
        );
        assert!(DIDTarget::from_str("not-a-did").is_err());
    }

    #[test]
    fn lookup_target_reports_an_unknown_hash() {
        let (_dir, store) = temp_store();
        let error = store
            .lookup_target(&DIDTarget::Hash("0a1b2c3d4e5f".into()))
            .unwrap_err();
        assert!(matches!(error, KeyStoreError::NotFound(_)));
    }

    #[test]
    fn incomplete_version_is_not_used_but_kept_and_reported() {
        let (_dir, store) = temp_store();
        let entry = store.commit(StagedKeys::generate(), &test_did()).unwrap();
        let first_key = entry.load_eddsa(KeyRole::Authorized, None).unwrap();
        // What an interrupted run leaves: the keys written before it stopped.
        entry.add_version(StagedKeys::generate()).unwrap();
        let incomplete = entry.entry_dir.join("0002");
        fs::remove_file(incomplete.join("assertion-private.pem")).unwrap();
        fs::remove_file(incomplete.join("assertion-public.pem")).unwrap();
        let saved_key = entry.load_eddsa(KeyRole::Authorized, Some(2)).unwrap();

        assert_eq!(entry.all_versions().unwrap(), [1]);
        assert_eq!(entry.latest_version().unwrap(), 1);
        assert_eq!(
            entry.load_eddsa(KeyRole::Authorized, None).unwrap(),
            first_key
        );
        let unfinished = [UnfinishedVersion {
            number: 2,
            directory: incomplete,
            state: UnfinishedState::Incomplete,
        }];
        assert_eq!(entry.unfinished_versions().unwrap(), unfinished);
        assert_eq!(entry.newer_unfinished_versions().unwrap(), unfinished);

        // Its number is not used again, so that nothing is written into it.
        assert_eq!(entry.add_version(StagedKeys::generate()).unwrap(), 3);
        assert_eq!(entry.all_versions().unwrap(), [1, 3]);
        assert_eq!(entry.unfinished_versions().unwrap(), unfinished);
        assert!(entry.newer_unfinished_versions().unwrap().is_empty());
        assert_eq!(
            entry.load_eddsa(KeyRole::Authorized, Some(2)).unwrap(),
            saved_key
        );
    }

    // A crash can leave a file without its contents.
    #[test]
    fn version_with_an_empty_key_file_is_incomplete() {
        let (_dir, store) = temp_store();
        let entry = store.commit(StagedKeys::generate(), &test_did()).unwrap();
        entry.add_version(StagedKeys::generate()).unwrap();
        fs::write(entry.entry_dir.join("0002/assertion-public.pem"), "").unwrap();
        assert_eq!(entry.latest_version().unwrap(), 1);
    }

    #[test]
    fn prepared_version_is_used_once_it_is_in_place() {
        let (_dir, store) = temp_store();
        let entry = store.commit(StagedKeys::generate(), &test_did()).unwrap();
        let keys = StagedKeys::generate();
        let new_key = keys.authorized_public_key();

        let pending = entry.prepare_version(keys).unwrap();
        assert_eq!(entry.all_versions().unwrap(), [1]);
        let unfinished = entry.unfinished_versions().unwrap();
        assert_eq!(unfinished.len(), 1);
        assert_eq!(unfinished[0].directory, pending.directory());
        assert_eq!(unfinished[0].state, UnfinishedState::Pending);
        let prepared = unfinished[0].load().unwrap();
        assert_eq!(prepared.authorized_public_key(), new_key);

        assert_eq!(pending.put_in_place().unwrap(), 2);
        drop(pending);
        let latest = entry.load_eddsa(KeyRole::Authorized, None).unwrap();
        assert_eq!(latest.verifying_key(), new_key);
        assert!(entry.unfinished_versions().unwrap().is_empty());
    }

    #[test]
    fn prepared_version_is_deleted_unless_it_is_kept() {
        let (_dir, store) = temp_store();
        let entry = store.commit(StagedKeys::generate(), &test_did()).unwrap();

        drop(entry.prepare_version(StagedKeys::generate()).unwrap());
        assert!(entry.unfinished_versions().unwrap().is_empty());

        let mut pending = entry.prepare_version(StagedKeys::generate()).unwrap();
        pending.keep();
        let directory = pending.directory().to_path_buf();
        drop(pending);
        assert_eq!(entry.unfinished_versions().unwrap().len(), 1);

        fs::remove_file(directory.join("assertion-public.pem")).unwrap();
        let unfinished = entry.unfinished_versions().unwrap();
        assert_eq!(unfinished[0].state, UnfinishedState::Abandoned);
    }

    #[test]
    #[cfg(unix)]
    fn private_keys_are_readable_only_by_the_owner_also_while_they_are_pending() {
        use std::os::unix::fs::PermissionsExt;
        let (_dir, store) = temp_store();
        let entry = store.commit(StagedKeys::generate(), &test_did()).unwrap();
        let pending = entry.prepare_version(StagedKeys::generate()).unwrap();

        for directory in [pending.directory(), &entry.snapshot_dir(1)] {
            for role in KeyRole::ALL {
                let path = directory.join(key_file_name(role, true));
                let mode = fs::metadata(path).unwrap().permissions().mode();
                assert_eq!(mode & 0o777, 0o600);
            }
        }
    }
}
