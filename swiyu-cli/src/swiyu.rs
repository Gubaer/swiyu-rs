//! Thin synchronous adapter over the async SWIYU Identifier and Trust Registry
//! clients in `swiyu-registries`. swiyu-cli is otherwise synchronous, so each call is driven
//! to completion via [`crate::cmd::block_on`]. The bearer token comes from
//! [`crate::oauth2`] (environment, token cache, or the OAuth2 refresh grant);
//! the registry client itself is credential-agnostic and takes the token per call.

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

/// Allocates a new DID space via the SWIYU identifier registry and returns the
/// registry-published DID-log URL plus the UUID extracted from it.
pub fn allocate_did_url(
    partner_id: String,
    registry_url: String,
) -> Result<Allocation, SwiyuError> {
    block_on(async move {
        let token = access_token(RegistryApi::Identifier).await?;
        let client = IdentifierRegistryClient::new(registry_url)?;
        Ok(client.allocate_did(&token, &partner_id).await?)
    })
}

/// Lists all identifier entries (DID spaces) of `partner_id`.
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

/// Uploads `entry_body` (a single line of JSON, no trailing newline) to the
/// identifier entry `identifier`, completing the DID's registration.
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

/// Fetches the proof-of-possession challenges of the open trust onboarding
/// submission from the Trust Registry API at `trust_registry_api_url`.
pub fn fetch_onboarding_challenges(
    trust_registry_api_url: &str,
) -> Result<Vec<ProofOfPossessionChallenge>, SwiyuError> {
    block_on(async move {
        let token = access_token(RegistryApi::Trust).await?;
        let client = TrustRegistryClient::new(trust_registry_api_url.to_string())?;
        Ok(client.fetch_onboarding_challenges(&token).await?)
    })
}

/// Submits all proofs of possession of the open trust onboarding submission
/// in one request.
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
