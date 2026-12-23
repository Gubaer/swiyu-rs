mod checks;
pub mod lookup;
pub mod onboard;
#[cfg(test)]
mod test_support;
pub mod verify;

use std::cmp::Reverse;

use swiyu_core::did::DID;
use swiyu_core::diddoc::DIDDocError;
use swiyu_core::jws::CompactJwsError;
use swiyu_core::key_id::KeyIdError;
use swiyu_core::statuslist::StatusListError;
use swiyu_core::truststatement::{IdentityTrustStatement, TrustStatementError};
use swiyu_registries::common::RegistryError;
use swiyu_registries::trust::TrustRegistryClient;

use crate::cmd::block_on;
use crate::cmd::didlog::LogError;
use crate::cmd::http::FetchError;
use crate::keystore::KeyStoreError;
use checks::IssuerKeyError;

#[derive(Debug, thiserror::Error)]
pub enum TrustError {
    #[error("--trust-registry-url or SWIYU_TRUST_REGISTRY_URL is required")]
    TrustRegistryUrlMissing,
    #[error("--trust-issuer or SWIYU_TRUST_ISSUER_DID is required")]
    TrustIssuerMissing,
    #[error("trust statement #{n} is malformed: {source}")]
    IdentityStatement {
        n: usize,
        #[source]
        source: TrustStatementError,
    },
    #[error("cannot load the DID log of '{did}': {source}")]
    SubjectResolution {
        did: Box<DID>,
        #[source]
        source: Box<LogError>,
    },
    #[error("cannot resolve the DID log of issuer '{issuer}': {source}")]
    IssuerResolution {
        issuer: Box<DID>,
        #[source]
        source: Box<LogError>,
    },
    #[error("the DID log of issuer '{0}' is empty")]
    IssuerLogEmpty(Box<DID>),
    #[error("the DID of issuer '{0}' is deactivated; its keys are no longer valid")]
    IssuerDeactivated(Box<DID>),
    #[error("status list at '{url}' is malformed: {reason}")]
    StatusListMalformed { url: String, reason: String },
    #[error("status list at '{url}' is malformed: {source}")]
    StatusListJws {
        url: String,
        #[source]
        source: CompactJwsError,
    },
    #[error("status list at '{url}' is malformed: kid '{kid}' is invalid: {source}")]
    StatusListKid {
        url: String,
        kid: String,
        #[source]
        source: KeyIdError,
    },
    #[error("status list at '{url}': issuer key resolution: {source}")]
    StatusListIssuerKey {
        url: String,
        #[source]
        source: IssuerKeyError,
    },
    #[error("status list at '{url}' cannot be used: {reason}")]
    StatusListNotUsable { url: String, reason: String },
    #[error("status list signature verification failed")]
    StatusListSignatureInvalid,
    #[error(transparent)]
    StatusList(#[from] StatusListError),
    #[error(transparent)]
    Registry(#[from] RegistryError),
    #[error(transparent)]
    Fetch(#[from] FetchError),
    #[error(transparent)]
    KeyStore(#[from] KeyStoreError),
    #[error(transparent)]
    DidDoc(#[from] DIDDocError),
}

pub(crate) fn fetch_statements(base_url: &str, did: &DID) -> Result<Vec<String>, TrustError> {
    let client = TrustRegistryClient::new(base_url.to_string())?;
    Ok(block_on(client.fetch_identity_trust_statements(did))?)
}

// Parses the statements, newest first.
pub(crate) fn parse_statements(jwts: &[String]) -> Result<Vec<IdentityTrustStatement>, TrustError> {
    let mut statements = Vec::with_capacity(jwts.len());
    for (index, jwt) in jwts.iter().enumerate() {
        let statement = jwt.parse::<IdentityTrustStatement>().map_err(|source| {
            TrustError::IdentityStatement {
                n: index + 1,
                source,
            }
        })?;
        statements.push(statement);
    }
    statements.sort_by_key(|statement| Reverse(statement.envelope.validity.iat));
    Ok(statements)
}
