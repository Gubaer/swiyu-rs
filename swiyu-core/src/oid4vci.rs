//! SWIYU OID4VCI profile constants.
//!
//! The protocol values the Swiss profile for issuance
//! (`swiss-profile-issuance:1.0.0`, OID4VCI 1.0) fixes regardless of
//! credential type — profile version, credential format, signing
//! algorithms, holder-key binding method, and proof type —
//! centralised so every SWIYU producer (issuer binaries) and
//! consumer (verifiers, test crates) reads from one source of
//! truth instead of duplicating string literals.
//!
//! One value is not a pure profile constant: the profile allows two
//! signing algorithms, and an issuer's
//! `credential_signing_alg_values_supported` must match the signing
//! key it is configured with. [`SIGNING_ALGS`] lists what the profile
//! allows; an issuer with a single key advertises only that key's
//! algorithm.

use serde_json::{Value, json};

use crate::jws;

/// `profile_version` an issuer's credential issuer metadata must carry.
pub const PROFILE_VERSION: &str = "swiss-profile-issuance:1.0.0";

/// OID4VCI credential format identifier for IETF SD-JWT Verifiable
/// Credentials. The former `vc+sd-jwt` is no longer accepted by the
/// SWIYU issuer.
pub const FORMAT: &str = "dc+sd-jwt";

/// JOSE algorithm ES256: ECDSA over the P-256 curve.
pub const SIGNING_ALG_ES256: &str = jws::ALG_ES256;

/// JOSE algorithm Ed25519 (RFC 9864), the fully-specified name for
/// EdDSA over Ed25519. SWIYU uses this name, not `EdDSA`.
pub const SIGNING_ALG_ED25519: &str = "Ed25519";

/// The JOSE algorithms the Swiss profile allows for credentials and
/// holder proof JWTs, ES256 first.
pub const SIGNING_ALGS: [&str; 2] = [SIGNING_ALG_ES256, SIGNING_ALG_ED25519];

/// Cryptographic-binding method SWIYU advertises in the OID4VCI
/// metadata: the holder key embedded as a JWK in the credential's
/// `cnf.jwk` claim. DID-based bindings are not in the profile.
pub const CRYPTOGRAPHIC_BINDING_METHOD_JWK: &str = "jwk";

/// OID4VCI proof type SWIYU wallets use to prove possession of the
/// holder key at credential issuance — a self-signed JWT.
pub const PROOF_TYPE_JWT: &str = "jwt";

/// `credential_signing_alg_values_supported` array for the SWIYU
/// profile: every algorithm in [`SIGNING_ALGS`].
pub fn credential_signing_alg_values_supported() -> Value {
    json!(SIGNING_ALGS)
}

/// `cryptographic_binding_methods_supported` array for the SWIYU
/// profile. Always `["jwk"]`.
pub fn cryptographic_binding_methods_supported() -> Value {
    json!([CRYPTOGRAPHIC_BINDING_METHOD_JWK])
}

/// `proof_types_supported` object for the SWIYU profile. One entry
/// keyed by [`PROOF_TYPE_JWT`] whose
/// `proof_signing_alg_values_supported` advertises every algorithm in
/// [`SIGNING_ALGS`].
pub fn proof_types_supported() -> Value {
    json!({
        PROOF_TYPE_JWT: {
            "proof_signing_alg_values_supported": SIGNING_ALGS
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_is_dc_sd_jwt() {
        assert_eq!(FORMAT, "dc+sd-jwt");
    }

    #[test]
    fn credential_signing_alg_values_list_es256_and_ed25519() {
        assert_eq!(
            credential_signing_alg_values_supported(),
            json!(["ES256", "Ed25519"])
        );
    }

    #[test]
    fn cryptographic_binding_methods_round_trips() {
        assert_eq!(cryptographic_binding_methods_supported(), json!(["jwk"]));
    }

    #[test]
    fn proof_types_advertises_jwt_with_es256_and_ed25519() {
        let v = proof_types_supported();
        assert_eq!(
            v["jwt"]["proof_signing_alg_values_supported"],
            json!(["ES256", "Ed25519"])
        );
    }
}
