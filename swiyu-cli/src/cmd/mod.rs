pub mod did;
pub mod didlog;
pub mod file;
pub mod http;
pub mod key;
pub mod pop;
pub mod trust;

use tokio::runtime::Builder;

use crate::keystore::{KeyStoreEntry, KeyStoreError};

// Building a current-thread runtime only fails on OS resource exhaustion, which
// this command cannot recover from.
pub(crate) fn block_on<F: Future>(future: F) -> F::Output {
    Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("building a current-thread tokio runtime")
        .block_on(future)
}

// For commands that use the latest key store version.
pub(crate) fn warn_about_unfinished_versions(entry: &KeyStoreEntry) -> Result<(), KeyStoreError> {
    for version in entry.newer_unfinished_versions()? {
        eprintln!(
            "warning: the key store version in '{}' is incomplete and is not used. \
             The DID log may already name its keys, so do not delete it. If it does, copy the \
             missing files from the version before and replace these keys with 'did rotate'.",
            version.directory.display()
        );
    }
    Ok(())
}
