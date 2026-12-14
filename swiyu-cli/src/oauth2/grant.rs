use std::time::Duration;

use serde_json::Value;
use zeroize::Zeroizing;

use super::OAuth2Error;
use super::credentials::ClientCredentials;

pub(super) struct GrantResponse {
    pub(super) access_token: Zeroizing<String>,
    /// The rotated refresh token. The realm normally returns one; `None` means
    /// the caller should keep using the token it sent.
    pub(super) refresh_token: Option<Zeroizing<String>>,
    pub(super) expires_in: Option<u64>,
}

/// Performs one OAuth2 `refresh_token` grant. SWIYU partner applications cannot
/// use `client_credentials` (the API gateway forbids it), so this is the only
/// way to obtain an access token.
pub(super) async fn refresh_token_grant(
    credentials: &ClientCredentials,
    refresh_token: &str,
) -> Result<GrantResponse, OAuth2Error> {
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| OAuth2Error::Transport(e.to_string()))?;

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
        .map_err(|e| OAuth2Error::Transport(e.to_string()))?;

    let status = response.status();
    let body = response
        .text()
        .await
        .map_err(|e| OAuth2Error::Transport(e.to_string()))?;

    if status.is_success() {
        return parse_grant_response(&body);
    }
    if status.is_client_error() {
        return Err(OAuth2Error::RefreshRejected(format_oauth_error(
            status.as_u16(),
            &body,
        )));
    }
    Err(OAuth2Error::Transport(format!(
        "token endpoint returned HTTP {}: {}",
        status.as_u16(),
        body
    )))
}

fn parse_grant_response(body: &str) -> Result<GrantResponse, OAuth2Error> {
    let value: Value = serde_json::from_str(body)
        .map_err(|e| OAuth2Error::Decode(format!("token endpoint body is not JSON: {e}")))?;
    let access_token = value
        .get("access_token")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            OAuth2Error::Decode("token endpoint response missing access_token".into())
        })?;
    let refresh_token = value
        .get("refresh_token")
        .and_then(Value::as_str)
        .map(|token| Zeroizing::new(token.to_string()));
    Ok(GrantResponse {
        access_token: Zeroizing::new(access_token.to_string()),
        refresh_token,
        expires_in: value.get("expires_in").and_then(Value::as_u64),
    })
}

fn format_oauth_error(status: u16, body: &str) -> String {
    let Ok(value) = serde_json::from_str::<Value>(body) else {
        return format!("HTTP {status}: {body}");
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
    async fn server_error_is_transport() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;

        let error = refresh_token_grant(&credentials(server.uri()), "seed-refresh")
            .await
            .err()
            .unwrap();
        assert!(matches!(error, OAuth2Error::Transport(_)));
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
        let response = parse_grant_response(r#"{"access_token":"access-A"}"#).unwrap();
        assert!(response.refresh_token.is_none());
        assert!(response.expires_in.is_none());
    }

    #[test]
    fn format_oauth_error_without_description() {
        let message = format_oauth_error(400, r#"{"error":"invalid_grant"}"#);
        assert_eq!(message, "HTTP 400: invalid_grant");
    }

    #[test]
    fn format_oauth_error_falls_back_to_raw_body() {
        let message = format_oauth_error(403, "not json at all");
        assert_eq!(message, "HTTP 403: not json at all");
    }
}
