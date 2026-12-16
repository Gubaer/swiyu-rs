pub mod create;
pub mod verify;

pub use create::{CreatePopArgs, cmd_create_pop};
pub use verify::{VerifyPopArgs, cmd_verify_pop};

use std::num::NonZeroU64;
use std::path::Path;

use serde_json::json;
use swiyu_core::did::{DID, DIDError};
use swiyu_core::diddoc::DIDDocError;
use swiyu_core::diddoc::public_keys::ed25519_verifying_key_to_multikey;
use swiyu_core::jws::{SigningKey, VerifyingKey};
use swiyu_core::key_id::KeyId;

use crate::cmd::didlog::{DIDLogSource, LogError, PersistedDIDLog};
use crate::keystore::{KeyRole, KeyStoreEntry, KeyStoreError};
use crate::unix_time;

#[derive(Debug, thiserror::Error)]
pub enum PopJwtError {
    #[error(
        "the {role} key{} is not referenced from the {relationship} of the latest DID document of {did}; \
         is the DID log current?",
        version.map(|version| format!(" (key store version {version})")).unwrap_or_default()
    )]
    KeyNotInDidDocument {
        role: KeyRole,
        relationship: &'static str,
        did: Box<DID>,
        version: Option<u32>,
    },
    #[error("the DID log belongs to {log_did}, not to {did}")]
    DidMismatch { did: Box<DID>, log_did: Box<DID> },
    #[error("the DID log is empty")]
    EmptyLog,
    #[error("the DID log's DID is invalid: {0}")]
    Did(#[from] DIDError),
    #[error(transparent)]
    DidDoc(#[from] DIDDocError),
    #[error(transparent)]
    Log(#[from] LogError),
    #[error(transparent)]
    KeyStore(#[from] KeyStoreError),
}

/// Creates a compact PoP JWT for `entry`'s `role` key: header `{alg, kid}`,
/// payload `{iss, iat, exp, nonce}` with `exp = iat + ttl`. For the P-256
/// keys the `kid` comes from the DID document (`input`, or the published log
/// fetched over HTTPS).
pub(crate) fn create_pop_jwt(
    entry: &KeyStoreEntry,
    role: KeyRole,
    version: Option<u32>,
    input: Option<&Path>,
    nonce: &str,
    ttl: NonZeroU64,
) -> Result<String, PopJwtError> {
    let (kid, signer) = resolve_role(entry, role, version, input)?;

    let now = unix_time::now();
    let payload = json!({
        "iss": entry.did().to_string(),
        "iat": now,
        "exp": now + ttl.get(),
        "nonce": nonce,
    });
    Ok(signer.sign_compact(&kid, &payload))
}

/// The `kid` of the authorized key is its `did:key`. The P-256 keys are named
/// by the DID document and change on rotation (`#assert-key-01`,
/// `#assert-key-02`, …), so their `kid` is looked up in the latest DID
/// document.
fn resolve_role(
    entry: &KeyStoreEntry,
    role: KeyRole,
    version: Option<u32>,
    input: Option<&Path>,
) -> Result<(String, SigningKey), PopJwtError> {
    let Some(relationship) = role.relationship() else {
        let signing_key = entry.load_eddsa(role, version)?;
        let pub_bytes = signing_key.verifying_key().to_bytes();
        let multikey = ed25519_verifying_key_to_multikey(&pub_bytes);
        return Ok((
            KeyId::DidKey(multikey).to_string(),
            SigningKey::Ed25519(signing_key),
        ));
    };
    let signing_key = entry.load_ecdsa(role, version)?;

    let did = entry.did();
    let loaded = match input {
        Some(path) => PersistedDIDLog::load(DIDLogSource::File(path.to_path_buf()))?,
        None => PersistedDIDLog::load(DIDLogSource::Did(did.clone()))?,
    };
    let log_did = loaded.log.did()?.ok_or(PopJwtError::EmptyLog)?;
    if &log_did != did {
        return Err(PopJwtError::DidMismatch {
            did: Box::new(did.clone()),
            log_did: Box::new(log_did),
        });
    }
    let document = loaded.log.did_doc()?.ok_or(PopJwtError::EmptyLog)?;
    let key = VerifyingKey::EcdsaP256(*signing_key.verifying_key());
    let method = document
        .methods_for(relationship)
        .into_iter()
        .find(|method| VerifyingKey::try_from(*method).is_ok_and(|method_key| method_key == key));
    match method {
        Some(method) => Ok((method.id().to_string(), SigningKey::EcdsaP256(signing_key))),
        None => Err(PopJwtError::KeyNotInDidDocument {
            role,
            relationship: relationship.name(),
            did: Box::new(did.clone()),
            version,
        }),
    }
}
