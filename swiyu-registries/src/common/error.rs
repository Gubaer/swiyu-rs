use thiserror::Error;

/// Errors returned by registry clients.
///
/// `is_retryable` separates transient failures (transport, 5xx, 429)
/// from permanent ones; callers driving retry/backoff use it directly
/// rather than re-classifying every variant by hand.
#[derive(Debug, Error)]
pub enum RegistryError {
    #[error("transport error: {0}")]
    Transport(#[source] reqwest::Error),

    #[error("registry returned HTTP {status}: {body}")]
    HttpStatus { status: u16, body: String },

    /// Every method that reads a response body can return this.
    #[error("response exceeds {max_bytes} bytes")]
    ResponseTooLarge { max_bytes: usize },

    #[error("{context} is not the expected JSON: {source}")]
    Json {
        context: &'static str,
        #[source]
        source: serde_json::Error,
    },

    #[error(
        "registry reports {total_pages} pages of {context}, more than the {max_pages} supported"
    )]
    TooManyPages {
        context: &'static str,
        total_pages: u32,
        max_pages: u32,
    },

    #[error("cannot extract the identifier from identifierRegistryUrl '{0}'")]
    NoIdentifierInUrl(String),
}

impl RegistryError {
    pub fn is_retryable(&self) -> bool {
        match self {
            RegistryError::Transport(_) => true,
            RegistryError::HttpStatus { status, .. } => {
                *status == 429 || (500..600).contains(status)
            }
            RegistryError::ResponseTooLarge { .. }
            | RegistryError::Json { .. }
            | RegistryError::TooManyPages { .. }
            | RegistryError::NoIdentifierInUrl(_) => false,
        }
    }
}
