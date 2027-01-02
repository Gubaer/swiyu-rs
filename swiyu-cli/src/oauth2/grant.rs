use std::str::FromStr;
use std::time::Duration;

use reqwest::redirect::Policy;
use serde::Deserialize;
use serde_json::Value;
use zeroize::Zeroizing;

use super::OAuth2Error;
use super::credentials::ClientCredentials;
use crate::cmd::http::body_excerpt;

const TOKEN_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

// Far more than a token response needs, but keeps a misbehaving server from filling the memory.
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

pub(super) struct GrantResponse {
    pub(super) access_token: Zeroizing<String>,
    // `None` means the caller should keep using the token it sent.
    pub(super) refresh_token: Option<Zeroizing<String>>,
    pub(super) expires_in: Option<u64>,
}

// SWIYU partner applications cannot use `client_credentials` (the API gateway
// forbids it), so this is the only way to obtain an access token.
pub(super) async fn refresh_token_grant(
    credentials: &ClientCredentials,
    refresh_token: &str,
) -> Result<GrantResponse, OAuth2Error> {
    let http = reqwest::Client::builder()
        .timeout(TOKEN_REQUEST_TIMEOUT)
        // A 307 or 308 redirect would send the client secret and the refresh token to its target.
        .redirect(Policy::none())
        .build()
        .map_err(OAuth2Error::Transport)?;

    let params = [
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
        ("client_id", credentials.customer_key.as_str()),
        ("client_secret", credentials.customer_secret.as_str()),
    ];

    let response = http
        .post(&credentials.token_url)
        .form(&params)
        .send()
        .await
        .map_err(OAuth2Error::Transport)?;

    let status = response.status();
    let body = read_body(response).await?;

    if status.is_success() {
        return GrantResponse::from_str(&body).map_err(OAuth2Error::Decode);
    }
    if status.is_client_error() {
        return Err(OAuth2Error::RefreshRejected(format_oauth_error(
            status.as_u16(),
            &body,
        )));
    }
    Err(OAuth2Error::ServerError {
        status: status.as_u16(),
        body: body_excerpt(&body),
    })
}

async fn read_body(mut response: reqwest::Response) -> Result<String, OAuth2Error> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(OAuth2Error::Transport)? {
        body.extend_from_slice(&chunk);
        if body.len() > MAX_RESPONSE_BYTES {
            return Err(OAuth2Error::ResponseTooLarge {
                max_bytes: MAX_RESPONSE_BYTES,
            });
        }
    }
    Ok(String::from_utf8_lossy(&body).into_owned())
}

// The token endpoint's JSON response, before the tokens are moved into
// `Zeroizing` strings.
#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    refresh_token: Option<String>,
    expires_in: Option<u64>,
}

impl FromStr for GrantResponse {
    type Err = serde_json::Error;

    fn from_str(body: &str) -> Result<Self, Self::Err> {
        let response: TokenResponse = serde_json::from_str(body)?;
        Ok(GrantResponse {
            access_token: Zeroizing::new(response.access_token),
            refresh_token: response.refresh_token.map(Zeroizing::new),
            expires_in: response.expires_in,
        })
    }
}

fn format_oauth_error(status: u16, body: &str) -> String {
    let Ok(value) = serde_json::from_str::<Value>(body) else {
        return format!("HTTP {status}: {}", body_excerpt(body));
    };
    let kind = value
        .get("error")
        .and_then(Value::as_str)
        .unwrap_or("(no error code)");
    let detail = value
        .get("error_description")
        .and_then(Value::as_str)
        .unwrap_or("");
    if detail.is_empty() {
        format!("HTTP {status}: {kind}")
    } else {
        format!("HTTP {status}: {kind}: {detail}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{body_string_contains, method};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn credentials(token_url: String) -> ClientCredentials {
        ClientCredentials {
            token_url,
            customer_key: "client-A".to_string(),
            customer_secret: Zeroizing::new("secret-A".to_string()),
            bootstrap_refresh_token: Zeroizing::new("seed-refresh".to_string()),
            bootstrap_variable: "SWIYU_BOOTSTRAP_REFRESH_TOKEN".to_string(),
        }
    }

    #[tokio::test]
    async fn happy_path_returns_both_tokens_and_lifetime() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(body_string_contains("grant_type=refresh_token"))
            .and(body_string_contains("refresh_token=seed-refresh"))
            .and(body_string_contains("client_id=client-A"))
            .and(body_string_contains("client_secret=secret-A"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "access-A",
                "refresh_token": "rotated-refresh",
                "expires_in": 90000,
                "token_type": "Bearer",
            })))
            .expect(1)
            .mount(&server)
            .await;

        let response = refresh_token_grant(&credentials(server.uri()), "seed-refresh")
            .await
            .unwrap();
        assert_eq!(*response.access_token, "access-A");
        assert_eq!(
            response.refresh_token.as_deref().map(String::as_str),
            Some("rotated-refresh")
        );
        assert_eq!(response.expires_in, Some(90000));
    }

    #[tokio::test]
    async fn client_error_is_refresh_rejected() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "error": "invalid_grant",
                "error_description": "Token is not active",
            })))
            .mount(&server)
            .await;

        let error = refresh_token_grant(&credentials(server.uri()), "seed-refresh")
            .await
            .err()
            .unwrap();
        match error {
            OAuth2Error::RefreshRejected(message) => {
                assert!(message.contains("invalid_grant"), "{message}");
                assert!(message.contains("Token is not active"), "{message}");
            }
            other => panic!("expected RefreshRejected, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn server_error_is_reported_with_status() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(503).set_body_string("a".repeat(1000)))
            .mount(&server)
            .await;

        let error = refresh_token_grant(&credentials(server.uri()), "seed-refresh")
            .await
            .err()
            .unwrap();
        assert!(matches!(
            error,
            OAuth2Error::ServerError { status: 503, body } if body == "a".repeat(200)
        ));
    }

    #[tokio::test]
    async fn redirect_is_not_followed() {
        let target = MockServer::start().await;
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(307).insert_header("Location", target.uri()))
            .mount(&server)
            .await;

        let error = refresh_token_grant(&credentials(server.uri()), "seed-refresh")
            .await
            .err()
            .unwrap();

        assert!(matches!(
            error,
            OAuth2Error::ServerError { status: 307, .. }
        ));
        assert!(target.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn oversized_response_is_rejected() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string("a".repeat(2 * 1024 * 1024)))
            .mount(&server)
            .await;

        let error = refresh_token_grant(&credentials(server.uri()), "seed-refresh")
            .await
            .err()
            .unwrap();
        assert!(matches!(error, OAuth2Error::ResponseTooLarge { .. }));
    }

    #[tokio::test]
    async fn non_json_success_body_is_decode_error() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string("not json"))
            .mount(&server)
            .await;

        let error = refresh_token_grant(&credentials(server.uri()), "seed-refresh")
            .await
            .err()
            .unwrap();
        assert!(matches!(error, OAuth2Error::Decode(_)));
    }

    #[test]
    fn missing_refresh_token_in_response_is_none() {
        let response = GrantResponse::from_str(r#"{"access_token":"access-A"}"#).unwrap();
        assert!(response.refresh_token.is_none());
        assert!(response.expires_in.is_none());
    }

    #[test]
    fn format_oauth_error_without_description() {
        let message = format_oauth_error(400, r#"{"error":"invalid_grant"}"#);
        assert_eq!(message, "HTTP 400: invalid_grant");
    }

    #[test]
    fn format_oauth_error_falls_back_to_the_start_of_the_body() {
        let message = format_oauth_error(403, "not json at all");
        assert_eq!(message, "HTTP 403: not json at all");

        let message = format_oauth_error(403, &"a".repeat(1000));
        assert_eq!(message, format!("HTTP 403: {}", "a".repeat(200)));
    }
}
