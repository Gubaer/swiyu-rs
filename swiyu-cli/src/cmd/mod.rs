pub mod did;
pub mod didlog;
pub mod file;
pub mod http;
pub mod key;
pub mod pop;
pub mod trust;

use tokio::runtime::Builder;

/// Drives a single async call to completion from swiyu-cli's otherwise
/// synchronous command code, used to invoke the async `swiyu-registries`
/// clients. Spins up a transient current-thread tokio runtime per call.
///
/// Building a current-thread runtime only fails on OS resource exhaustion,
/// which is an environment failure this command cannot act on; there is no
/// useful recovery, so we treat it as unreachable.
pub(crate) fn block_on<F: Future>(future: F) -> F::Output {
    Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("building a current-thread tokio runtime")
        .block_on(future)
}
