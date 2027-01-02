use std::time::Duration;

use reqwest::StatusCode;
use reqwest::redirect::Policy;
use serde::de::DeserializeOwned;

use super::RegistryError;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

// Generous compared to realistic responses (DID logs in the hundreds of KB, pages of statements or
// entries in the tens of KB), but keeps a misbehaving server from filling the memory.
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

// An error body ends up in the error message.
const MAX_ERROR_BODY_BYTES: usize = 8 * 1024;

pub(crate) fn default_http_client(user_agent: &str) -> Result<reqwest::Client, RegistryError> {
    client_builder(user_agent)
        .https_only(true)
        .build()
        .map_err(RegistryError::Transport)
}

// Separate from `default_http_client` because tests need a client that accepts plain HTTP.
fn client_builder(user_agent: &str) -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .timeout(REQUEST_TIMEOUT)
        .connect_timeout(CONNECT_TIMEOUT)
        // A redirect would send proofs and logs to another server, whose answer would then count as
        // the answer of the registry.
        .redirect(Policy::none())
        .user_agent(user_agent)
}

// Sends the request and returns the response if its status is 2xx.
pub(crate) async fn send_request(
    request: reqwest::RequestBuilder,
) -> Result<reqwest::Response, RegistryError> {
    let response = request.send().await.map_err(RegistryError::Transport)?;
    ensure_success(response).await
}

// Records the HTTP status as the `status` field of the current span and turns a
// non-2xx response into `RegistryError::HttpStatus` carrying the start of the response body.
pub(crate) async fn ensure_success(
    response: reqwest::Response,
) -> Result<reqwest::Response, RegistryError> {
    let status = response.status();
    tracing::Span::current().record("status", status.as_u16());
    if status.is_success() {
        return Ok(response);
    }
    let body = read_at_most(response, MAX_ERROR_BODY_BYTES)
        .await
        .unwrap_or_default();
    Err(http_status_error(status, &body))
}

pub(crate) fn http_status_error(status: StatusCode, body: &[u8]) -> RegistryError {
    let start = &body[..body.len().min(MAX_ERROR_BODY_BYTES)];
    RegistryError::HttpStatus {
        status: status.as_u16(),
        body: String::from_utf8_lossy(start).into_owned(),
    }
}

// Reads the response body as UTF-8 text, replacing invalid sequences. Stops downloading a body that
// is too large.
pub(crate) async fn read_text(response: reqwest::Response) -> Result<String, RegistryError> {
    let body = read_at_most(response, MAX_RESPONSE_BYTES + 1)
        .await
        .map_err(RegistryError::Transport)?;
    if body.len() > MAX_RESPONSE_BYTES {
        return Err(RegistryError::ResponseTooLarge {
            max_bytes: MAX_RESPONSE_BYTES,
        });
    }
    Ok(String::from_utf8_lossy(&body).into_owned())
}

async fn read_at_most(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, reqwest::Error> {
    let mut body = Vec::new();
    while body.len() < max_bytes {
        match response.chunk().await? {
            Some(chunk) => body.extend_from_slice(&chunk),
            None => break,
        }
    }
    body.truncate(max_bytes);
    Ok(body)
}

// Reads the body of a successful response as JSON. `context` names what the
// body should be, for the error message.
pub(crate) async fn read_json<T: DeserializeOwned>(
    response: reqwest::Response,
    context: &'static str,
) -> Result<T, RegistryError> {
    let body = read_text(response).await?;
    serde_json::from_str(&body).map_err(|source| RegistryError::Json { context, source })
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    async fn respond(status: u16, body: String) -> reqwest::Response {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(status).set_body_string(body))
            .mount(&server)
            .await;
        reqwest::get(server.uri()).await.unwrap()
    }

    #[tokio::test]
    async fn body_up_to_the_limit_is_returned() {
        let body = "a".repeat(MAX_RESPONSE_BYTES);
        let response = respond(200, body.clone()).await;
        assert!(read_text(response).await.unwrap() == body);
    }

    #[tokio::test]
    async fn body_over_the_limit_is_rejected() {
        let response = respond(200, "a".repeat(MAX_RESPONSE_BYTES + 1)).await;
        let error = read_text(response).await.unwrap_err();
        assert!(matches!(error, RegistryError::ResponseTooLarge { .. }));
        assert!(!error.is_retryable());
    }

    #[tokio::test]
    async fn redirects_are_not_followed() {
        let target = MockServer::start().await;
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .respond_with(ResponseTemplate::new(307).insert_header("Location", target.uri()))
            .mount(&server)
            .await;

        let client = client_builder("test").build().unwrap();
        let response = client.put(server.uri()).body("log").send().await.unwrap();

        assert!(matches!(
            ensure_success(response).await,
            Err(RegistryError::HttpStatus { status: 307, .. })
        ));
        assert!(target.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn default_client_refuses_plain_http() {
        let server = MockServer::start().await;

        let client = default_http_client("test").unwrap();

        assert!(client.get(server.uri()).send().await.is_err());
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn error_body_is_shortened() {
        let response = respond(503, "a".repeat(MAX_ERROR_BODY_BYTES + 1)).await;
        match ensure_success(response).await {
            Err(RegistryError::HttpStatus { status: 503, body }) => {
                assert_eq!(body.len(), MAX_ERROR_BODY_BYTES);
            }
            other => panic!("expected HttpStatus, got {other:?}"),
        }
    }
}
