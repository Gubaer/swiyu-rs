// Fixtures shared by the tests of the `pop` commands.

use std::num::NonZeroU64;
use std::path::{Path, PathBuf};

use tempfile::TempDir;

use super::CreatePopArgs;
use crate::cmd::did::test_support::{only_entry, store_with_did};
use crate::keystore::{DIDTarget, KeyRole, KeyStore, KeyStoreEntry};

// A DID with its key store entry and the path of its log.
pub(crate) fn did_with_log() -> (TempDir, KeyStore, KeyStoreEntry, PathBuf) {
    let (directory, store, log_path) = store_with_did();
    let entry = only_entry(&store);
    (directory, store, entry, log_path)
}

// A PoP for the DID of `entry`, signed with its assertion key and written to stdout.
pub(crate) fn pop_args(entry: &KeyStoreEntry, log_path: &Path) -> CreatePopArgs {
    CreatePopArgs {
        did: DIDTarget::Hash(entry.hash().to_string()),
        input: Some(log_path.to_path_buf()),
        role: KeyRole::Assertion,
        nonce: Some("nonce".into()),
        ttl: NonZeroU64::new(3600).unwrap(),
        version: None,
        out: None,
        force: false,
    }
}
