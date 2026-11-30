//! Async client for the SWIYU Status Registry.

mod create;
mod list;
mod update;

pub use create::StatusListEntry;
pub use list::{ListParams, StatusListEntriesPage, StatusListEntrySummary};

use crate::common::{RegistryError, default_http_client};

/// Async HTTP client for the SWIYU Status Registry.
///
/// `new` builds a hardened default `reqwest::Client` (30 s request
/// timeout, 10 s connect timeout, HTTPS-only, identifying user
/// agent). `with_http` injects a pre-configured client — used by
/// tests against local mock servers and by callers that want to
/// share a connection pool across multiple registries.
///
/// Methods take `&self`, and `reqwest::Client` is internally
/// `Arc`-shared, so a single instance can serve a worker pool
/// without further wrapping. The `AccessToken` for protected
/// operations is supplied per call rather than held on the client,
/// so a single instance can serve every tenant in a multi-tenant
/// process.
pub struct StatusRegistryClient {
    base_url: String,
    http: reqwest::Client,
}

impl StatusRegistryClient {
    pub fn new(base_url: String) -> Result<Self, RegistryError> {
        let http = default_http_client(concat!(
            "swiyu-status-registry-client/",
            env!("CARGO_PKG_VERSION")
        ))?;
        Ok(Self::with_http(base_url, http))
    }

    pub fn with_http(base_url: String, http: reqwest::Client) -> Self {
        Self { base_url, http }
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }
}
