// Connects to the SWIYU registries: a registry client plus the access token from `oauth2`. The
// clients are credential-agnostic, so the token is passed per call.
//
// The client comes first: a token refresh would be wasted on a URL that the client rejects.

use swiyu_registries::{
    AccessToken, IdentifierRegistryClient, RegistryError, TrustRegistryApiClient,
};

use crate::cmd::block_on;
use crate::oauth2::{OAuth2Error, RegistryApi, access_token};

#[derive(Debug, thiserror::Error)]
pub enum SwiyuError {
    #[error("--trust-registry-api-url or SWIYU_TRUST_REGISTRY_API_URL is required")]
    TrustRegistryApiUrlMissing,
    #[error(transparent)]
    OAuth2(#[from] OAuth2Error),
    #[error(transparent)]
    Registry(#[from] RegistryError),
}

// How the `did` commands get a registry client and its access token for a registry URL. They take
// it as a parameter, because the real one needs credentials and HTTPS, which tests do not have.
pub type ConnectIdentifierRegistry =
    fn(&str) -> Result<(IdentifierRegistryClient, AccessToken), SwiyuError>;

pub fn connect_identifier_registry(
    registry_url: &str,
) -> Result<(IdentifierRegistryClient, AccessToken), SwiyuError> {
    let client = IdentifierRegistryClient::new(registry_url)?;
    let token = block_on(access_token(RegistryApi::Identifier))?;
    Ok((client, token))
}

pub fn connect_trust_registry(
    trust_registry_api_url: Option<&str>,
) -> Result<(TrustRegistryApiClient, AccessToken), SwiyuError> {
    let trust_registry_api_url =
        trust_registry_api_url.ok_or(SwiyuError::TrustRegistryApiUrlMissing)?;
    let client = TrustRegistryApiClient::new(trust_registry_api_url)?;
    let token = block_on(access_token(RegistryApi::Trust))?;
    Ok((client, token))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unusable_url_is_rejected_before_a_token_is_requested() {
        let url = "https://registry.example?a=b";
        assert!(matches!(
            connect_identifier_registry(url),
            Err(SwiyuError::Registry(RegistryError::InvalidBaseUrl { .. }))
        ));
        assert!(matches!(
            connect_trust_registry(Some(url)),
            Err(SwiyuError::Registry(RegistryError::InvalidBaseUrl { .. }))
        ));
    }
}
