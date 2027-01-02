pub mod did;
pub mod didlog;
pub mod file;
pub mod http;
pub mod key;
pub mod pop;
pub mod trust;

use tokio::runtime::Builder;

use crate::keystore::{UnfinishedState, UnfinishedVersion};

// Building a current-thread runtime only fails on OS resource exhaustion, which
// this command cannot recover from.
pub(crate) fn block_on<F: Future>(future: F) -> F::Output {
    Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("building a current-thread tokio runtime")
        .block_on(future)
}

// Pass the versions newer than the one a command uses.
pub(crate) fn warn_about_unfinished_versions(versions: &[UnfinishedVersion]) {
    for version in versions {
        let directory = version.directory.display();
        match version.state {
            UnfinishedState::Abandoned => eprintln!(
                "note: '{directory}' was left by an interrupted 'did rotate' before a DID log \
                 named its keys; you can delete it."
            ),
            UnfinishedState::Pending => eprintln!(
                "warning: '{directory}' holds the keys of an interrupted 'did rotate', which are \
                 not used. If a DID log names them, run 'did rotate' or 'did deactivate' with \
                 this log, which puts them in place first. Delete them only if no log names them."
            ),
            UnfinishedState::Incomplete => eprintln!(
                "warning: the key store version in '{directory}' is incomplete and is not used. \
                 The DID log may already name its keys, so do not delete it. If it does, copy the \
                 missing files from the version before and replace these keys with 'did rotate'."
            ),
        }
    }
}
