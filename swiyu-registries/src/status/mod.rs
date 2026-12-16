//! Async client for the SWIYU Status Registry.

mod create;
mod list;
mod update;

pub use create::StatusListEntry;
pub use list::{ListParams, StatusListEntriesPage, StatusListEntrySummary};

use crate::common::{RegistryError, default_http_client};

/// Async HTTP client for the SWIYU Status Registry.
pub struct StatusRegistryClient {
    base_url: String,
    http: reqwest::Client,
}

impl StatusRegistryClient {
    /// Builds the client with a hardened default `reqwest::Client` (30 s
    /// request timeout, 10 s connect timeout, HTTPS-only, identifying user
    /// agent).
    pub fn new(base_url: String) -> Result<Self, RegistryError> {
        let http = default_http_client(concat!(
            "swiyu-status-registry-client/",
            env!("CARGO_PKG_VERSION")
        ))?;
        Ok(Self::with_http(base_url, http))
    }

    /// Builds the client with a pre-configured `reqwest::Client` — used by
    /// tests against local mock servers and by callers that want to share a
    /// connection pool across multiple registries.
    pub fn with_http(base_url: String, http: reqwest::Client) -> Self {
        // Trimmed once here so every endpoint can append a path starting with `/`.
        let base_url = base_url.trim_end_matches('/').to_string();
        Self { base_url, http }
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }
}
