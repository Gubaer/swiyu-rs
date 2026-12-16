pub mod did;
pub mod didlog;
pub mod file;
pub mod http;
pub mod key;
pub mod pop;
pub mod trust;

use tokio::runtime::Builder;

// Building a current-thread runtime only fails on OS resource exhaustion, which
// this command cannot recover from.
pub(crate) fn block_on<F: Future>(future: F) -> F::Output {
    Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("building a current-thread tokio runtime")
        .block_on(future)
}
