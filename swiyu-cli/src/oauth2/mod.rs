// An access token supplied in the environment is used as is while it is valid.
// Otherwise swiyu-cli runs the OAuth2 `refresh_token` grant and keeps the rotated
// refresh token in a local token cache, because the SWIYU realm invalidates a
// refresh token shortly after it is used.

mod cache;
mod credentials;
mod grant;

use std::env;
use std::io;
use std::path::{Path, PathBuf};

use swiyu_registries::AccessToken;

use crate::cmd::http::with_root_cause;
use crate::unix_time;

use cache::TokenCache;
use credentials::{ClientCredentials, TokenSource};

pub(crate) use credentials::RegistryApi;

#[derive(Debug, thiserror::Error)]
pub enum OAuth2Error {
    #[error("{0} is not set")]
    MissingVariable(&'static str),
    #[error("SWIYU_TOKEN_URL is not an https URL: {0}")]
    InvalidTokenUrl(String),
    #[error(
        "no SWIYU credentials for the {api}: set {prefix}CUSTOMER_KEY, {prefix}CUSTOMER_SECRET \
         and {prefix}BOOTSTRAP_REFRESH_TOKEN (or the generic SWIYU_CUSTOMER_KEY, \
         SWIYU_CUSTOMER_SECRET and SWIYU_BOOTSTRAP_REFRESH_TOKEN), or an access token in \
         {prefix}ACCESS_TOKEN or SWIYU_ACCESS_TOKEN"
    )]
    NoCredentials {
        api: &'static str,
        prefix: &'static str,
    },
    #[error("incomplete credential set: {present} is set but {missing} is not")]
    IncompleteCredentialSet { present: String, missing: String },
    #[error(
        "the access token in {variable} expired at {expired_at}; set a new one, or set a \
         credential set so swiyu-cli can refresh it"
    )]
    AccessTokenExpired {
        variable: String,
        expired_at: String,
    },
    #[error("refresh token rejected: {0}")]
    RefreshRejected(String),
    #[error("token endpoint transport: {}", with_root_cause(.0))]
    Transport(#[source] reqwest::Error),
    #[error("the response of the token endpoint exceeds {max_bytes} bytes")]
    ResponseTooLarge { max_bytes: usize },
    #[error("token endpoint returned HTTP {status}: {body}")]
    ServerError { status: u16, body: String },
    #[error("token endpoint response is not the expected JSON: {0}")]
    Decode(#[source] serde_json::Error),
    #[error("cannot read token cache {}: {source}", path.display())]
    CacheRead {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error(
        "cannot parse token cache {} ({source}); delete the file to start over",
        path.display()
    )]
    CacheParse {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
    #[error("cannot write token cache {}: {source}", path.display())]
    CacheWrite {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("cannot resolve home directory for the token cache")]
    HomeDirNotFound,
}

pub(crate) async fn access_token(api: RegistryApi) -> Result<AccessToken, OAuth2Error> {
    let now = unix_time::now();
    match credentials::resolve(api, &environment_variable, now)? {
        TokenSource::AccessToken(token) => Ok(AccessToken::new(token.to_string())),
        TokenSource::Refresh {
            credentials,
            expired_access_token,
        } => {
            if let Some(expired) = expired_access_token {
                eprintln!(
                    "note: the access token in {} expired at {}; refreshing instead",
                    expired.variable,
                    unix_time::iso8601(expired.expired_at)
                );
            }
            let cache_path = TokenCache::default_path()?;
            access_token_via_cache(&credentials, &cache_path, now).await
        }
    }
}

// Without a cached refresh token for this seed, the bootstrap token is used.
async fn access_token_via_cache(
    credentials: &ClientCredentials,
    cache_path: &Path,
    now: u64,
) -> Result<AccessToken, OAuth2Error> {
    let mut token_cache = TokenCache::load(cache_path)?;
    let seed_sha256 = cache::seed_sha256(&credentials.bootstrap_refresh_token);

    if let Some(token) =
        token_cache.valid_access_token(&credentials.customer_key, &seed_sha256, now)
    {
        return Ok(AccessToken::new(token));
    }

    let cached_refresh_token = token_cache.refresh_token(&credentials.customer_key, &seed_sha256);
    let refresh_token = match &cached_refresh_token {
        Some(token) => token.clone(),
        None => credentials.bootstrap_refresh_token.to_string(),
    };

    let response = match grant::refresh_token_grant(credentials, &refresh_token).await {
        Ok(response) => response,
        Err(OAuth2Error::RefreshRejected(reason)) if cached_refresh_token.is_some() => {
            return Err(OAuth2Error::RefreshRejected(format!(
                "{reason}; the refresh token cached in {} is no longer valid, put a new \
                 bootstrap refresh token from the portal into {}",
                cache_path.display(),
                credentials.bootstrap_variable
            )));
        }
        Err(error) => return Err(error),
    };

    let rotated_refresh_token = match &response.refresh_token {
        Some(token) => token.to_string(),
        None => refresh_token,
    };
    token_cache.store(
        &credentials.customer_key,
        cache::CacheEntry {
            seed_sha256,
            refresh_token: rotated_refresh_token,
            access_token: response.access_token.to_string(),
            access_token_expires_at: now.saturating_add(response.expires_in.unwrap_or(0)),
        },
    );
    // The access token is good for this run even if saving fails, so report the
    // problem instead of failing the command.
    if let Err(error) = token_cache.save(cache_path) {
        eprintln!("warning: {error}; the rotated refresh token was not saved");
    }

    Ok(AccessToken::new(response.access_token.to_string()))
}

fn environment_variable(name: &str) -> Option<String> {
    match env::var(name) {
        Ok(value) if !value.trim().is_empty() => Some(value),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{body_string_contains, method};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    use zeroize::Zeroizing;

    const NOW: u64 = 1_800_000_000;
    const LIFETIME: u64 = 90_000;

    fn credentials(token_url: String, bootstrap: &str) -> ClientCredentials {
        ClientCredentials {
            token_url,
            customer_key: "key-A".to_string(),
            customer_secret: Zeroizing::new("secret-A".to_string()),
            bootstrap_refresh_token: Zeroizing::new(bootstrap.to_string()),
            bootstrap_variable: "SWIYU_BOOTSTRAP_REFRESH_TOKEN".to_string(),
        }
    }

    async fn mount_grant(server: &MockServer, sent: &str, rotated: &str, expected_calls: u64) {
        Mock::given(method("POST"))
            .and(body_string_contains(format!("refresh_token={sent}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": format!("access-from-{sent}"),
                "refresh_token": rotated,
                "expires_in": LIFETIME,
            })))
            .expect(expected_calls)
            .mount(server)
            .await;
    }

    fn cached_refresh_token(path: &Path, bootstrap: &str) -> Option<String> {
        TokenCache::load(path)
            .unwrap()
            .refresh_token("key-A", &cache::seed_sha256(bootstrap))
    }

    #[tokio::test]
    async fn first_run_uses_bootstrap_and_caches_rotated_token() {
        let server = MockServer::start().await;
        mount_grant(&server, "seed", "rotated-1", 1).await;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("tokens.json");

        access_token_via_cache(&credentials(server.uri(), "seed"), &path, NOW)
            .await
            .unwrap();

        assert_eq!(
            cached_refresh_token(&path, "seed").as_deref(),
            Some("rotated-1")
        );
    }

    // The refresh token that was sent is used up, so the rotated one must be saved in any case.
    #[tokio::test]
    async fn excessive_lifetime_does_not_lose_the_rotated_token() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "access",
                "refresh_token": "rotated-1",
                "expires_in": u64::MAX,
            })))
            .mount(&server)
            .await;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("tokens.json");

        access_token_via_cache(&credentials(server.uri(), "seed"), &path, NOW)
            .await
            .unwrap();

        assert_eq!(
            cached_refresh_token(&path, "seed").as_deref(),
            Some("rotated-1")
        );
    }

    #[tokio::test]
    async fn valid_cached_access_token_skips_the_grant() {
        let server = MockServer::start().await;
        // `expect(1)`: the second call must be served from the cache.
        mount_grant(&server, "seed", "rotated-1", 1).await;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("tokens.json");
        let credentials = credentials(server.uri(), "seed");

        access_token_via_cache(&credentials, &path, NOW)
            .await
            .unwrap();
        access_token_via_cache(&credentials, &path, NOW + 60)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn expired_cached_access_token_refreshes_with_rotated_token() {
        let server = MockServer::start().await;
        mount_grant(&server, "seed", "rotated-1", 1).await;
        mount_grant(&server, "rotated-1", "rotated-2", 1).await;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("tokens.json");
        let credentials = credentials(server.uri(), "seed");

        access_token_via_cache(&credentials, &path, NOW)
            .await
            .unwrap();
        access_token_via_cache(&credentials, &path, NOW + LIFETIME)
            .await
            .unwrap();

        assert_eq!(
            cached_refresh_token(&path, "seed").as_deref(),
            Some("rotated-2")
        );
    }

    #[tokio::test]
    async fn new_bootstrap_token_replaces_the_cache_entry() {
        let server = MockServer::start().await;
        mount_grant(&server, "old-seed", "rotated-old", 1).await;
        mount_grant(&server, "new-seed", "rotated-new", 1).await;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("tokens.json");

        access_token_via_cache(&credentials(server.uri(), "old-seed"), &path, NOW)
            .await
            .unwrap();
        access_token_via_cache(&credentials(server.uri(), "new-seed"), &path, NOW + 60)
            .await
            .unwrap();

        assert_eq!(
            cached_refresh_token(&path, "new-seed").as_deref(),
            Some("rotated-new")
        );
    }

    #[tokio::test]
    async fn rejected_cached_refresh_token_names_the_bootstrap_variable() {
        let server = MockServer::start().await;
        mount_grant(&server, "seed", "rotated-1", 1).await;
        Mock::given(method("POST"))
            .and(body_string_contains("refresh_token=rotated-1"))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "error": "invalid_grant",
            })))
            .mount(&server)
            .await;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("tokens.json");
        let credentials = credentials(server.uri(), "seed");

        access_token_via_cache(&credentials, &path, NOW)
            .await
            .unwrap();
        let error = access_token_via_cache(&credentials, &path, NOW + LIFETIME)
            .await
            .unwrap_err();

        match error {
            OAuth2Error::RefreshRejected(message) => {
                assert!(message.contains("invalid_grant"), "{message}");
                assert!(
                    message.contains("SWIYU_BOOTSTRAP_REFRESH_TOKEN"),
                    "{message}"
                );
            }
            other => panic!("expected RefreshRejected, got {other:?}"),
        }
    }
}
