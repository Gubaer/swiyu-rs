// Synchronous adapter over the async registry clients in `swiyu-registries`;
// swiyu-cli is otherwise synchronous. The registry clients are credential-agnostic,
// so the bearer token from `oauth2` is passed per call.

use swiyu_registries::common::RegistryError;
use swiyu_registries::identifier::{Allocation, IdentifierEntry, IdentifierRegistryClient};
use swiyu_registries::trust::{
    ProofOfPossessionChallenge, TrustOnboardingSubmission, TrustRegistryClient,
};

use crate::cmd::block_on;
use crate::oauth2::{OAuth2Error, RegistryApi, access_token};

#[derive(Debug, thiserror::Error)]
pub enum SwiyuError {
    #[error(transparent)]
    OAuth2(#[from] OAuth2Error),
    #[error(transparent)]
    Registry(#[from] RegistryError),
}

pub fn allocate_did_url(partner_id: &str, registry_url: &str) -> Result<Allocation, SwiyuError> {
    block_on(async move {
        let token = access_token(RegistryApi::Identifier).await?;
        let client = IdentifierRegistryClient::new(registry_url.to_string())?;
        Ok(client.allocate_did(&token, partner_id).await?)
    })
}

pub fn list_identifier_entries(
    partner_id: &str,
    registry_url: &str,
) -> Result<Vec<IdentifierEntry>, SwiyuError> {
    block_on(async move {
        let token = access_token(RegistryApi::Identifier).await?;
        let client = IdentifierRegistryClient::new(registry_url.to_string())?;
        Ok(client.list_identifier_entries(&token, partner_id).await?)
    })
}

// `entry_body` is a single line of JSON without a trailing newline.
pub fn publish_entry(
    registry_url: &str,
    partner_id: &str,
    identifier: &str,
    entry_body: &str,
) -> Result<(), SwiyuError> {
    block_on(async move {
        let token = access_token(RegistryApi::Identifier).await?;
        let client = IdentifierRegistryClient::new(registry_url.to_string())?;
        Ok(client
            .publish_log_entry(&token, partner_id, identifier, entry_body)
            .await?)
    })
}

pub fn fetch_onboarding_challenges(
    trust_registry_api_url: &str,
) -> Result<Vec<ProofOfPossessionChallenge>, SwiyuError> {
    block_on(async move {
        let token = access_token(RegistryApi::Trust).await?;
        let client = TrustRegistryClient::new(trust_registry_api_url.to_string())?;
        Ok(client.fetch_onboarding_challenges(&token).await?)
    })
}

pub fn submit_proofs_of_possession(
    trust_registry_api_url: &str,
    proofs_of_possession: &[String],
) -> Result<TrustOnboardingSubmission, SwiyuError> {
    block_on(async move {
        let token = access_token(RegistryApi::Trust).await?;
        let client = TrustRegistryClient::new(trust_registry_api_url.to_string())?;
        Ok(client
            .submit_proofs_of_possession(&token, proofs_of_possession)
            .await?)
    })
}
