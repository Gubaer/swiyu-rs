use std::time::Duration;

use serde::de::DeserializeOwned;

use super::RegistryError;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) fn default_http_client(user_agent: &str) -> Result<reqwest::Client, RegistryError> {
    reqwest::Client::builder()
        .timeout(REQUEST_TIMEOUT)
        .connect_timeout(CONNECT_TIMEOUT)
        .https_only(true)
        .user_agent(user_agent)
        .build()
        .map_err(RegistryError::Transport)
}

// Records the HTTP status as the `status` field of the current span and turns a
// non-2xx response into `RegistryError::HttpStatus` carrying the response body.
pub(crate) async fn ensure_success(
    response: reqwest::Response,
) -> Result<reqwest::Response, RegistryError> {
    let status = response.status();
    tracing::Span::current().record("status", status.as_u16());
    if status.is_success() {
        return Ok(response);
    }
    let body = response.text().await.unwrap_or_default();
    Err(RegistryError::HttpStatus {
        status: status.as_u16(),
        body,
    })
}

// Reads the body of a successful response as JSON. `context` names what the
// body should be, for the error message.
pub(crate) async fn read_json<T: DeserializeOwned>(
    response: reqwest::Response,
    context: &'static str,
) -> Result<T, RegistryError> {
    let body = response.text().await.map_err(RegistryError::Transport)?;
    serde_json::from_str(&body).map_err(|source| RegistryError::Json { context, source })
}
