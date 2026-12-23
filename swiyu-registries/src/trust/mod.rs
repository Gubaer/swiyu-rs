//! Async client for the SWIYU Trust Registry.

mod fetch;
mod onboarding;
mod vqps_submission;

pub use fetch::SubjectStatementType;
pub use onboarding::{ProofOfPossessionChallenge, TrustOnboardingSubmission};
pub use vqps_submission::{VqpsPublicationResult, VqpsSubmission, VqpsSubmissionRequest};

use crate::common::{RegistryError, default_http_client};

/// Async HTTP client for the SWIYU Trust Registry.
pub struct TrustRegistryClient {
    base_url: String,
    http: reqwest::Client,
}

impl TrustRegistryClient {
    /// Builds a client with a hardened default `reqwest::Client`: 30 s request
    /// timeout, 10 s connect timeout, HTTPS-only, identifying user agent.
    pub fn new(base_url: String) -> Result<Self, RegistryError> {
        let http = default_http_client(concat!(
            "swiyu-trust-registry-client/",
            env!("CARGO_PKG_VERSION")
        ))?;
        Ok(Self::with_http(base_url, http))
    }

    /// Injects a pre-configured client — used by tests against local mock
    /// servers and by callers sharing a connection pool across registries.
    pub fn with_http(base_url: String, http: reqwest::Client) -> Self {
        // Trimmed once here so every endpoint can append a path starting with `/`.
        let base_url = base_url.trim_end_matches('/').to_string();
        Self { base_url, http }
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }
}
