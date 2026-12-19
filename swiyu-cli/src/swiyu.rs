// Connects to the SWIYU registries: a registry client plus the access token from `oauth2`. The
// clients are credential-agnostic, so the token is passed per call.

use swiyu_registries::common::{AccessToken, RegistryError};
use swiyu_registries::identifier::IdentifierRegistryClient;
use swiyu_registries::trust::TrustRegistryClient;

use crate::cmd::block_on;
use crate::oauth2::{OAuth2Error, RegistryApi, access_token};

#[derive(Debug, thiserror::Error)]
pub enum SwiyuError {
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
    let token = block_on(access_token(RegistryApi::Identifier))?;
    let client = IdentifierRegistryClient::new(registry_url.to_string())?;
    Ok((client, token))
}

pub fn connect_trust_registry(
    trust_registry_api_url: &str,
) -> Result<(TrustRegistryClient, AccessToken), SwiyuError> {
    let token = block_on(access_token(RegistryApi::Trust))?;
    let client = TrustRegistryClient::new(trust_registry_api_url.to_string())?;
    Ok((client, token))
}
