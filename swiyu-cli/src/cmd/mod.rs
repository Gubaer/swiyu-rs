pub mod did;
pub mod didlog;
pub mod file;
pub mod http;
pub mod key;
pub mod pop;
pub mod trust;

use chrono::{DateTime, SecondsFormat};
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

/// Formats a Unix timestamp as a UTC ISO-8601 string with `Z` suffix
/// (e.g. `2026-04-29T18:23:00Z`). Falls back to the raw integer rendered as
/// a string if the timestamp is out of range.
pub(crate) fn iso8601(unix_secs: u64) -> String {
    DateTime::from_timestamp(unix_secs as i64, 0)
        .map(|dt| dt.to_rfc3339_opts(SecondsFormat::Secs, true))
        .unwrap_or_else(|| unix_secs.to_string())
}

/// Errors raised when the SWIYU identifier-registry credentials are required but
/// were not supplied. The `&'static str` is appended to the message verbatim — use
/// `""` when `--no-publish` is not a meaningful escape (as in `did create`, where the
/// POST to allocate the DID URL is mandatory regardless of `--no-publish`), or
/// `" (or use --no-publish)"` when it is (as in `did rotate` / `did deactivate`).
#[derive(Debug, thiserror::Error)]
pub enum RegistryArgsError {
    #[error("provide --partner-id or set SWIYU_PARTNER_ID{0}")]
    PartnerIdMissing(&'static str),
    #[error("provide --registry-url or set SWIYU_IDENTIFIER_REGISTRY_URL{0}")]
    RegistryUrlMissing(&'static str),
}

/// Validates that both `partner_id` and `registry_url` are present, returning
/// the values as a tuple or a [`RegistryArgsError`] indicating which is missing.
pub(crate) fn require_registry_credentials(
    partner_id: Option<String>,
    registry_url: Option<String>,
    no_publish_hint: &'static str,
) -> Result<(String, String), RegistryArgsError> {
    let partner_id = partner_id.ok_or(RegistryArgsError::PartnerIdMissing(no_publish_hint))?;
    let registry_url =
        registry_url.ok_or(RegistryArgsError::RegistryUrlMissing(no_publish_hint))?;
    Ok((partner_id, registry_url))
}
