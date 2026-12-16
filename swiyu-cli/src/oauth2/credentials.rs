use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;
use zeroize::Zeroizing;

use super::OAuth2Error;
use crate::unix_time;

/// A cached or supplied access token is treated as expired this many seconds
/// before its actual expiry, so it cannot run out between the check and the
/// registry call.
pub(super) const EXPIRY_MARGIN_SECS: u64 = 60;

const GENERIC_PREFIX: &str = "SWIYU_";
const TOKEN_URL_VARIABLE: &str = "SWIYU_TOKEN_URL";

/// A SWIYU API with its own credential variables, named as in the SWIYU
/// onboarding cookbook (`SWIYU_<API>_REGISTRY_<FIELD>`).
#[derive(Clone, Copy, Debug)]
pub(crate) enum RegistryApi {
    // The status registry joins once a swiyu-cli command calls an
    // authenticated endpoint on it.
    Identifier,
    Trust,
}

impl RegistryApi {
    fn env_prefix(self) -> &'static str {
        match self {
            RegistryApi::Identifier => "SWIYU_IDENTIFIER_REGISTRY_",
            RegistryApi::Trust => "SWIYU_TRUST_REGISTRY_",
        }
    }

    fn display_name(self) -> &'static str {
        match self {
            RegistryApi::Identifier => "identifier registry",
            RegistryApi::Trust => "trust registry",
        }
    }
}

/// The inputs of the OAuth2 `refresh_token` grant for one partner application.
pub(super) struct ClientCredentials {
    pub(super) token_url: String,
    pub(super) customer_key: String,
    pub(super) customer_secret: Zeroizing<String>,
    pub(super) bootstrap_refresh_token: Zeroizing<String>,
    /// Name of the variable the bootstrap refresh token came from, for error hints.
    pub(super) bootstrap_variable: String,
}

pub(super) enum TokenSource {
    /// An access token supplied directly through the environment.
    AccessToken(Zeroizing<String>),
    /// Obtain an access token with the refresh grant (or from the token cache).
    Refresh {
        credentials: ClientCredentials,
        /// Set when a supplied access token was ignored because it has expired.
        expired_access_token: Option<ExpiredAccessToken>,
    },
}

pub(super) struct ExpiredAccessToken {
    pub(super) variable: String,
    pub(super) expired_at: u64,
}

/// Decides how to authenticate against `api`.
///
/// Precedence: a supplied access token that has not expired wins. Otherwise the
/// API-specific credential set is used, falling back to the generic one. A set
/// is all or nothing: a partially filled set is an error, it never borrows
/// fields from the other set.
pub(super) fn resolve(
    api: RegistryApi,
    lookup: &impl Fn(&str) -> Option<String>,
    now: u64,
) -> Result<TokenSource, OAuth2Error> {
    let supplied_access_token = read_access_token(api, lookup);

    let Some((variable, token)) = supplied_access_token else {
        return match resolve_client_credentials(api, lookup)? {
            Some(credentials) => Ok(TokenSource::Refresh {
                credentials,
                expired_access_token: None,
            }),
            None => Err(OAuth2Error::NoCredentials {
                api: api.display_name(),
                prefix: api.env_prefix(),
            }),
        };
    };

    let expired_at = match jwt_expiry(&token) {
        Some(expiry) if expiry <= now + EXPIRY_MARGIN_SECS => expiry,
        // Not expired, or not a JWT we can read: let the registry decide.
        _ => return Ok(TokenSource::AccessToken(token)),
    };

    match resolve_client_credentials(api, lookup)? {
        Some(credentials) => Ok(TokenSource::Refresh {
            credentials,
            expired_access_token: Some(ExpiredAccessToken {
                variable,
                expired_at,
            }),
        }),
        None => Err(OAuth2Error::AccessTokenExpired {
            variable,
            expired_at: unix_time::iso8601(expired_at),
        }),
    }
}

fn read_access_token(
    api: RegistryApi,
    lookup: &impl Fn(&str) -> Option<String>,
) -> Option<(String, Zeroizing<String>)> {
    for prefix in [api.env_prefix(), GENERIC_PREFIX] {
        let variable = format!("{prefix}ACCESS_TOKEN");
        if let Some(token) = lookup(&variable) {
            return Some((variable, Zeroizing::new(token)));
        }
    }
    None
}

fn resolve_client_credentials(
    api: RegistryApi,
    lookup: &impl Fn(&str) -> Option<String>,
) -> Result<Option<ClientCredentials>, OAuth2Error> {
    for prefix in [api.env_prefix(), GENERIC_PREFIX] {
        if let Some(credentials) = read_credential_set(prefix, lookup)? {
            return Ok(Some(credentials));
        }
    }
    Ok(None)
}

/// Reads the set `<prefix>CUSTOMER_KEY`, `<prefix>CUSTOMER_SECRET` and
/// `<prefix>BOOTSTRAP_REFRESH_TOKEN`. Returns `None` if none of them is set.
fn read_credential_set(
    prefix: &str,
    lookup: &impl Fn(&str) -> Option<String>,
) -> Result<Option<ClientCredentials>, OAuth2Error> {
    let key_variable = format!("{prefix}CUSTOMER_KEY");
    let secret_variable = format!("{prefix}CUSTOMER_SECRET");
    let bootstrap_variable = format!("{prefix}BOOTSTRAP_REFRESH_TOKEN");

    let customer_key = lookup(&key_variable);
    let customer_secret = lookup(&secret_variable);
    let bootstrap_refresh_token = lookup(&bootstrap_variable);

    match (customer_key, customer_secret, bootstrap_refresh_token) {
        (Some(customer_key), Some(customer_secret), Some(bootstrap_refresh_token)) => {
            Ok(Some(ClientCredentials {
                token_url: read_token_url(lookup)?,
                customer_key,
                customer_secret: Zeroizing::new(customer_secret),
                bootstrap_refresh_token: Zeroizing::new(bootstrap_refresh_token),
                bootstrap_variable,
            }))
        }
        (None, None, None) => Ok(None),
        (customer_key, customer_secret, bootstrap_refresh_token) => {
            let fields = [
                (key_variable, customer_key.is_some()),
                (secret_variable, customer_secret.is_some()),
                (bootstrap_variable, bootstrap_refresh_token.is_some()),
            ];
            Err(incomplete_set_error(&fields))
        }
    }
}

/// `fields` holds each variable name with whether it is set; at least one is
/// set and at least one is not.
fn incomplete_set_error(fields: &[(String, bool)]) -> OAuth2Error {
    let mut present = String::new();
    let mut missing = String::new();
    for (variable, is_set) in fields {
        if *is_set && present.is_empty() {
            present = variable.clone();
        }
        if !*is_set && missing.is_empty() {
            missing = variable.clone();
        }
    }
    OAuth2Error::IncompleteCredentialSet { present, missing }
}

fn read_token_url(lookup: &impl Fn(&str) -> Option<String>) -> Result<String, OAuth2Error> {
    let token_url =
        lookup(TOKEN_URL_VARIABLE).ok_or(OAuth2Error::MissingVariable(TOKEN_URL_VARIABLE))?;
    if !crate::is_https_url(&token_url) {
        return Err(OAuth2Error::InvalidTokenUrl(token_url));
    }
    Ok(token_url)
}

/// Reads the `exp` claim of a JWT without verifying its signature. Only used to
/// give a clear message for an expired token; the registry does the real check.
fn jwt_expiry(token: &str) -> Option<u64> {
    let payload = token.split('.').nth(1)?;
    let bytes = URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')).ok()?;
    let claims: Value = serde_json::from_slice(&bytes).ok()?;
    claims.get("exp")?.as_u64()
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    const NOW: u64 = 1_800_000_000;
    const TOKEN_URL: &str = "https://keycloak.example/token";

    fn lookup_from(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> + use<> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect();
        move |name| map.get(name).cloned()
    }

    fn jwt_with_expiry(exp: u64) -> String {
        let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256"}"#);
        let payload = URL_SAFE_NO_PAD.encode(format!(r#"{{"exp":{exp}}}"#));
        format!("{header}.{payload}.signature")
    }

    fn generic_set() -> Vec<(&'static str, &'static str)> {
        vec![
            ("SWIYU_TOKEN_URL", TOKEN_URL),
            ("SWIYU_CUSTOMER_KEY", "generic-key"),
            ("SWIYU_CUSTOMER_SECRET", "generic-secret"),
            ("SWIYU_BOOTSTRAP_REFRESH_TOKEN", "generic-seed"),
        ]
    }

    fn specific_set() -> Vec<(&'static str, &'static str)> {
        vec![
            ("SWIYU_IDENTIFIER_REGISTRY_CUSTOMER_KEY", "specific-key"),
            (
                "SWIYU_IDENTIFIER_REGISTRY_CUSTOMER_SECRET",
                "specific-secret",
            ),
            (
                "SWIYU_IDENTIFIER_REGISTRY_BOOTSTRAP_REFRESH_TOKEN",
                "specific-seed",
            ),
        ]
    }

    fn refresh_credentials(source: TokenSource) -> ClientCredentials {
        match source {
            TokenSource::Refresh { credentials, .. } => credentials,
            TokenSource::AccessToken(_) => panic!("expected the refresh grant"),
        }
    }

    #[test]
    fn generic_set_is_used_when_no_specific_set_exists() {
        let lookup = lookup_from(&generic_set());
        let credentials =
            refresh_credentials(resolve(RegistryApi::Identifier, &lookup, NOW).unwrap());
        assert_eq!(credentials.customer_key, "generic-key");
        assert_eq!(credentials.token_url, TOKEN_URL);
        assert_eq!(
            credentials.bootstrap_variable,
            "SWIYU_BOOTSTRAP_REFRESH_TOKEN"
        );
    }

    #[test]
    fn specific_set_overrides_generic_set() {
        let mut pairs = generic_set();
        pairs.extend(specific_set());
        let lookup = lookup_from(&pairs);
        let credentials =
            refresh_credentials(resolve(RegistryApi::Identifier, &lookup, NOW).unwrap());
        assert_eq!(credentials.customer_key, "specific-key");
        assert_eq!(*credentials.customer_secret, "specific-secret");
        assert_eq!(*credentials.bootstrap_refresh_token, "specific-seed");
    }

    #[test]
    fn incomplete_specific_set_is_an_error_even_with_a_generic_set() {
        let mut pairs = generic_set();
        pairs.push(("SWIYU_IDENTIFIER_REGISTRY_CUSTOMER_KEY", "specific-key"));
        let lookup = lookup_from(&pairs);
        let result = resolve(RegistryApi::Identifier, &lookup, NOW);
        match result {
            Err(OAuth2Error::IncompleteCredentialSet { present, missing }) => {
                assert_eq!(present, "SWIYU_IDENTIFIER_REGISTRY_CUSTOMER_KEY");
                assert_eq!(missing, "SWIYU_IDENTIFIER_REGISTRY_CUSTOMER_SECRET");
            }
            _ => panic!("expected IncompleteCredentialSet"),
        }
    }

    #[test]
    fn no_credentials_at_all_is_an_error() {
        let lookup = lookup_from(&[("SWIYU_TOKEN_URL", TOKEN_URL)]);
        let result = resolve(RegistryApi::Identifier, &lookup, NOW);
        assert!(matches!(result, Err(OAuth2Error::NoCredentials { .. })));
    }

    #[test]
    fn trust_registry_uses_its_own_set_and_ignores_the_identifier_set() {
        let mut pairs = generic_set();
        pairs.extend(specific_set());
        pairs.push(("SWIYU_TRUST_REGISTRY_CUSTOMER_KEY", "trust-key"));
        pairs.push(("SWIYU_TRUST_REGISTRY_CUSTOMER_SECRET", "trust-secret"));
        pairs.push(("SWIYU_TRUST_REGISTRY_BOOTSTRAP_REFRESH_TOKEN", "trust-seed"));
        let lookup = lookup_from(&pairs);
        let credentials = refresh_credentials(resolve(RegistryApi::Trust, &lookup, NOW).unwrap());
        assert_eq!(credentials.customer_key, "trust-key");

        let without_trust_set = lookup_from(&[generic_set(), specific_set()].concat());
        let credentials =
            refresh_credentials(resolve(RegistryApi::Trust, &without_trust_set, NOW).unwrap());
        assert_eq!(credentials.customer_key, "generic-key");
    }

    #[test]
    fn missing_token_url_is_an_error() {
        let lookup = lookup_from(&specific_set());
        let result = resolve(RegistryApi::Identifier, &lookup, NOW);
        assert!(matches!(
            result,
            Err(OAuth2Error::MissingVariable("SWIYU_TOKEN_URL"))
        ));
    }

    #[test]
    fn non_https_token_url_is_an_error() {
        let mut pairs = specific_set();
        pairs.push(("SWIYU_TOKEN_URL", "http://keycloak.example/token"));
        let lookup = lookup_from(&pairs);
        let result = resolve(RegistryApi::Identifier, &lookup, NOW);
        assert!(matches!(result, Err(OAuth2Error::InvalidTokenUrl(_))));
    }

    #[test]
    fn valid_access_token_wins_over_credential_set() {
        let token = jwt_with_expiry(NOW + 3600);
        let mut pairs = generic_set();
        pairs.push(("SWIYU_ACCESS_TOKEN", &token));
        let lookup = lookup_from(&pairs);
        match resolve(RegistryApi::Identifier, &lookup, NOW).unwrap() {
            TokenSource::AccessToken(supplied) => assert_eq!(*supplied, token),
            TokenSource::Refresh { .. } => panic!("expected the supplied access token"),
        }
    }

    #[test]
    fn specific_access_token_overrides_generic_access_token() {
        let generic = jwt_with_expiry(NOW + 3600);
        let specific = jwt_with_expiry(NOW + 7200);
        let lookup = lookup_from(&[
            ("SWIYU_ACCESS_TOKEN", &generic),
            ("SWIYU_IDENTIFIER_REGISTRY_ACCESS_TOKEN", &specific),
        ]);
        match resolve(RegistryApi::Identifier, &lookup, NOW).unwrap() {
            TokenSource::AccessToken(supplied) => assert_eq!(*supplied, specific),
            TokenSource::Refresh { .. } => panic!("expected the supplied access token"),
        }
    }

    #[test]
    fn opaque_access_token_is_used_as_is() {
        let lookup = lookup_from(&[("SWIYU_ACCESS_TOKEN", "not-a-jwt")]);
        assert!(matches!(
            resolve(RegistryApi::Identifier, &lookup, NOW).unwrap(),
            TokenSource::AccessToken(_)
        ));
    }

    #[test]
    fn expired_access_token_falls_back_to_refresh() {
        let token = jwt_with_expiry(NOW - 10);
        let mut pairs = generic_set();
        pairs.push(("SWIYU_ACCESS_TOKEN", &token));
        let lookup = lookup_from(&pairs);
        match resolve(RegistryApi::Identifier, &lookup, NOW).unwrap() {
            TokenSource::Refresh {
                expired_access_token: Some(expired),
                ..
            } => {
                assert_eq!(expired.variable, "SWIYU_ACCESS_TOKEN");
                assert_eq!(expired.expired_at, NOW - 10);
            }
            _ => panic!("expected the refresh grant with an expiry note"),
        }
    }

    #[test]
    fn access_token_within_the_margin_counts_as_expired() {
        let token = jwt_with_expiry(NOW + EXPIRY_MARGIN_SECS - 1);
        let mut pairs = generic_set();
        pairs.push(("SWIYU_ACCESS_TOKEN", &token));
        let lookup = lookup_from(&pairs);
        assert!(matches!(
            resolve(RegistryApi::Identifier, &lookup, NOW).unwrap(),
            TokenSource::Refresh {
                expired_access_token: Some(_),
                ..
            }
        ));
    }

    #[test]
    fn expired_access_token_without_credentials_is_an_error() {
        let token = jwt_with_expiry(NOW - 10);
        let lookup = lookup_from(&[("SWIYU_IDENTIFIER_REGISTRY_ACCESS_TOKEN", &token)]);
        match resolve(RegistryApi::Identifier, &lookup, NOW) {
            Err(OAuth2Error::AccessTokenExpired { variable, .. }) => {
                assert_eq!(variable, "SWIYU_IDENTIFIER_REGISTRY_ACCESS_TOKEN");
            }
            _ => panic!("expected AccessTokenExpired"),
        }
    }
}
