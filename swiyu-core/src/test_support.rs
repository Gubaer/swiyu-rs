// Fixtures shared by the unit tests.

use std::sync::LazyLock;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::SigningKey as Ed25519SigningKey;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey as EcdsaSigningKey, VerifyingKey as EcdsaVerifyingKey};
use serde_json::{Value, json};

use crate::did::DID;
use crate::didlog::{Genesis, VerifiedDIDLog};

pub(crate) const NOW: u64 = 1_790_000_000;

pub(crate) fn ed25519_key(seed: u8) -> Ed25519SigningKey {
    Ed25519SigningKey::from_bytes(&[seed; 32])
}

pub(crate) fn p256_key(seed: u8) -> EcdsaSigningKey {
    EcdsaSigningKey::from_slice(&[seed; 32]).unwrap()
}

pub(crate) fn p256_public_key(seed: u8) -> EcdsaVerifyingKey {
    *p256_key(seed).verifying_key()
}

pub(crate) fn genesis() -> Genesis {
    Genesis {
        did: DID::from_log_url("https://issuer.example.com/did.jsonl").unwrap(),
        authentication_key: p256_public_key(1),
        assertion_key: p256_public_key(2),
        next_update_keys: vec![],
    }
}

// A DID with the update key `ed25519_key(7)`, the authentication key `p256_key(1)` and the
// assertion key `p256_key(2)`. Created only once, because the SCID depends on the current time.
pub(crate) fn issuer() -> VerifiedDIDLog {
    static ISSUER: LazyLock<VerifiedDIDLog> =
        LazyLock::new(|| VerifiedDIDLog::create(genesis(), &ed25519_key(7)).unwrap());
    ISSUER.clone()
}

pub(crate) fn compact_jwt(header: &Value, payload: &Value, signature: &[u8]) -> String {
    format!(
        "{}.{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(payload.to_string()),
        URL_SAFE_NO_PAD.encode(signature)
    )
}

// A statement of the Trust Protocol whose signature does not verify. For tests of the parser.
pub(crate) fn unsigned_statement(typ: &str, payload: &Value) -> String {
    let header = json!({
        "typ": typ,
        "profile_version": "swiss-profile-trust:1.0.0",
        "alg": "ES256",
        "kid": "did:webvh:Qmissuerxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:trust.example.com#assert-key-01",
    });
    compact_jwt(&header, payload, b"not a signature")
}

pub(crate) fn signed_jwt(header: &Value, payload: &Value, key: &EcdsaSigningKey) -> String {
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(payload.to_string())
    );
    let signature: Signature = key.sign(signing_input.as_bytes());
    format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    )
}
