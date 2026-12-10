pub mod lookup;
pub mod onboard;
pub mod verify;

use swiyu_core::did::{DID, DIDError};
use swiyu_core::diddoc::DIDDocError;
use swiyu_core::statuslist::StatusListError;
use swiyu_core::truststatement::{IdentityTrustStatementError, TrustStatementError};
use swiyu_registries::common::RegistryError;
use swiyu_registries::trust::TrustRegistryClient;

use crate::cmd::ResolveError;
use crate::cmd::http::FetchError;
use crate::keystore::KeyStoreError;

#[cfg(test)]
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
#[cfg(test)]
use serde_json::Value;
#[cfg(test)]
use sha2::{Digest, Sha256};

#[derive(Debug, thiserror::Error)]
pub enum TrustError {
    #[error("--trust-registry-url or SWIYU_TRUST_REGISTRY_URL is required")]
    TrustRegistryUrlMissing,
    #[error("--trust-issuer or SWIYU_TRUST_ISSUER_DID is required")]
    TrustIssuerMissing,
    #[error("trust statement #{n} is malformed: {source}")]
    Statement {
        n: usize,
        #[source]
        source: TrustStatementError,
    },
    #[error("trust statement #{n} is malformed: {source}")]
    IdentityStatement {
        n: usize,
        #[source]
        source: IdentityTrustStatementError,
    },
    #[error("cannot resolve issuer DID log for '{iss}': {reason}")]
    IssuerResolution { iss: String, reason: String },
    #[error("status list at '{url}' is malformed: {reason}")]
    StatusListMalformed { url: String, reason: String },
    #[error("status list signature verification failed")]
    StatusListSignatureInvalid,
    #[error(transparent)]
    StatusList(#[from] StatusListError),
    #[error(transparent)]
    Registry(#[from] RegistryError),
    #[error(transparent)]
    Fetch(#[from] FetchError),
    #[error(transparent)]
    Resolve(#[from] ResolveError),
    #[error(transparent)]
    Did(#[from] DIDError),
    #[error(transparent)]
    DidDoc(#[from] DIDDocError),
    #[error(transparent)]
    KeyStore(#[from] KeyStoreError),
}

/// Fetches the identity trust statements for `did` from the registry at `base_url`,
/// returning the raw JWT strings (empty when the registry has none).
///
/// `swiyu-registries`' client is async; didtool is otherwise synchronous, so we
/// spin up a transient current-thread tokio runtime to drive the single call.
pub(crate) fn fetch_statements(base_url: &str, did: &DID) -> Result<Vec<String>, TrustError> {
    let client = TrustRegistryClient::new(base_url.to_string())?;
    Ok(crate::cmd::block_on(
        client.fetch_identity_trust_statements(did),
    )?)
}

// ── Test fixtures (cfg(test) only, shared across submodules) ─────────────────

/// Builds a single SD-JWT VC string with the given disclosed claims.
/// The signature segment is junk — callers that need a valid signature must
/// build their own JWT.
#[cfg(test)]
pub(crate) fn build_jwt(payload_extra: Value, disclosures: Vec<serde_json::Value>) -> String {
    use serde_json::json;
    let mut sd_hashes: Vec<String> = Vec::new();
    let mut encoded_disclosures: Vec<String> = Vec::new();
    for d in &disclosures {
        let json = serde_json::to_string(d).unwrap();
        let enc = URL_SAFE_NO_PAD.encode(json.as_bytes());
        let hash = URL_SAFE_NO_PAD.encode(Sha256::digest(enc.as_bytes()));
        sd_hashes.push(hash);
        encoded_disclosures.push(enc);
    }

    let mut payload = json!({
        "_sd": sd_hashes,
        "_sd_alg": "sha-256",
        "vct": "TrustStatementIdentityV1",
        "iss": "did:tdw:Q123:trust-reg.example.com:api:v1:did:abc",
        "iat": 1776683538u64,
        "exp": 1798761600u64,
        "nbf": 1767225600u64,
        "status": {
            "status_list": {
                "type": "SwissTokenStatusList-1.0",
                "idx": 643,
                "uri": "https://status-reg.example.com/api/v1/statuslist/abc.jwt",
            }
        }
    });
    let payload_obj = payload.as_object_mut().unwrap();
    if let Some(extra_obj) = payload_extra.as_object() {
        for (k, v) in extra_obj {
            payload_obj.insert(k.clone(), v.clone());
        }
    }

    let header =
        json!({ "alg": "ES256", "kid": "did:tdw:Q123:...:abc#assert-key-02", "typ": "vc+sd-jwt" });
    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
    let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
    let sig_b64 = URL_SAFE_NO_PAD.encode(b"junk-signature-not-verified");
    let mut out = format!("{header_b64}.{payload_b64}.{sig_b64}");
    for d in encoded_disclosures {
        out.push('~');
        out.push_str(&d);
    }
    out.push('~');
    out
}

/// Builds an identity trust statement (Trust Protocol 2.0) about `subject`,
/// issued by `did:webvh:QmIssuer:trust.example.com`. `payload_overrides`
/// replace or add payload claims. The signature segment is junk.
#[cfg(test)]
pub(crate) fn build_identity_statement_jwt(subject: &str, payload_overrides: Value) -> String {
    use serde_json::json;
    let header = json!({
        "typ": "swiyu-identity-trust-statement+jwt",
        "profile_version": "swiss-profile-trust:1.0.0",
        "alg": "ES256",
        "kid": "did:webvh:QmIssuer:trust.example.com#assert-key-01",
    });
    let mut payload = json!({
        "sub": subject,
        "jti": "07f289d5-8b1f-4604-bf72-53bdcb71ee05",
        "iat": 1776683538u64,
        "exp": 1798761600u64,
        "status": {
            "status_list": {
                "idx": 7,
                "uri": "https://status-reg.example.com/api/v1/statuslist/abc.jwt",
            }
        },
        "entity_name": "Example AG",
        "is_state_actor": false,
    });
    if let Some(overrides) = payload_overrides.as_object() {
        for (claim, value) in overrides {
            payload[claim] = value.clone();
        }
    }
    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
    let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
    let signature_b64 = URL_SAFE_NO_PAD.encode(b"junk-signature-not-verified");
    format!("{header_b64}.{payload_b64}.{signature_b64}")
}
