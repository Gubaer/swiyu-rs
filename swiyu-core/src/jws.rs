//! JWS (JSON Web Signature) verification keyed by a public key the
//! header carries inline as `jwk`.
//!
//! Two callers in this codebase share this shape:
//!
//! - swiyu-issuer's OIDC4VCI credential endpoint (the wallet
//!   proof-of-possession JWT).
//! - swiyu-cli's `verify-pop` command.
//!
//! Both want to take a parsed JWS header, dispatch on `alg`, parse
//! the embedded `jwk` into a verifying key, and check the signature
//! over the JWS signing input. The supported set is the same in
//! both places: `EdDSA` (Ed25519) and `ES256` (P-256) — these are
//! the algorithms SD-JWT VC and OIDC4VCI wallet stacks actually use.
//!
//! [`CompactJws`] splits and decodes a JWS in compact serialisation
//! (`header.payload.signature`). Higher-level concerns (header and
//! claim validation, error mapping) stay at the call site.
//!
//! # Example
//!
//! ```ignore
//! use serde_json::json;
//! use swiyu_core::jws::verify_with_embedded_jwk;
//!
//! let header = json!({
//!     "alg": "EdDSA",
//!     "jwk": { "kty": "OKP", "crv": "Ed25519", "x": "<base64url>" },
//! });
//! verify_with_embedded_jwk(&header, signing_input, &signature_bytes)?;
//! ```

use std::error::Error;
use std::fmt;
use std::str::FromStr;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{
    Signature as Ed25519Signature, SigningKey as Ed25519SigningKey,
    VerifyingKey as Ed25519VerifyingKey,
};
use ed25519_dalek::{SignatureError, Signer as _, Verifier as _};
use p256::ecdsa::{
    Signature as EcdsaSignature, SigningKey as EcdsaSigningKey, VerifyingKey as EcdsaVerifyingKey,
};
use serde_json::{Map, Value, json};

use crate::diddoc::public_keys::{CURVE_ED25519, CURVE_P256, ECKeyError};
use crate::diddoc::{DIDDocError, PublicKey, PublicKeyJWK, PublicKeyMultibase, VerificationMethod};

/// JWS `alg` of Ed25519 signatures.
pub const ALG_EDDSA: &str = "EdDSA";
/// JWS `alg` of ECDSA P-256 signatures.
pub const ALG_ES256: &str = "ES256";
/// The JWS algorithms this module verifies.
pub const SUPPORTED_ALGS: [&str; 2] = [ALG_EDDSA, ALG_ES256];

#[derive(Debug)]
pub enum JwsVerifyError {
    /// Header `alg` is not one of the algorithms this module
    /// supports (`EdDSA` or `ES256`).
    UnsupportedAlg(String),
    /// Header `alg` is supported, but the embedded `jwk` describes
    /// a key for a different algorithm.
    AlgKeyMismatch { alg: String, jwk_alg: &'static str },
    /// `jwk` field is missing, has the wrong shape, or the encoded
    /// key material is invalid.
    MalformedJwk(String),
    /// The `jwk` is not a valid JWK.
    Jwk(DIDDocError),
    /// The `x` coordinate of an Ed25519 JWK is not base64url.
    JwkCoordinate(base64::DecodeError),
    /// The bytes of an Ed25519 JWK are not a valid public key.
    Ed25519Key(SignatureError),
    /// A P-256 JWK is not a valid public key.
    P256Key(ECKeyError),
    /// A multibase-encoded key is not a valid Ed25519 multikey.
    MalformedMultikey(DIDDocError),
    /// Signature is the wrong number of bytes for the algorithm.
    /// EdDSA and ES256 (in JWS form, raw `R || S`) are both 64
    /// bytes.
    InvalidSignatureLength { expected: usize, actual: usize },
    /// Signature is well-formed but did not verify against the key.
    SignatureMismatch,
}

impl fmt::Display for JwsVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedAlg(alg) => write!(
                f,
                "unsupported alg {alg:?}; expected \"EdDSA\" or \"ES256\""
            ),
            Self::AlgKeyMismatch { alg, jwk_alg } => write!(
                f,
                "alg {alg:?} does not match the jwk type (jwk implies alg={jwk_alg:?})"
            ),
            Self::MalformedJwk(msg) => write!(f, "malformed jwk: {msg}"),
            Self::Jwk(source) => write!(f, "malformed jwk: {source}"),
            Self::JwkCoordinate(source) => write!(f, "malformed jwk: `x` not base64url: {source}"),
            Self::Ed25519Key(source) => write!(f, "invalid Ed25519 public key: {source}"),
            Self::P256Key(source) => write!(f, "malformed jwk: {source}"),
            Self::MalformedMultikey(source) => write!(f, "malformed multikey: {source}"),
            Self::InvalidSignatureLength { expected, actual } => write!(
                f,
                "invalid signature length: expected {expected} bytes, got {actual}"
            ),
            Self::SignatureMismatch => write!(f, "signature did not verify"),
        }
    }
}

impl Error for JwsVerifyError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::MalformedMultikey(source) | Self::Jwk(source) => Some(source),
            Self::JwkCoordinate(source) => Some(source),
            Self::Ed25519Key(source) => Some(source),
            Self::P256Key(source) => Some(source),
            _ => None,
        }
    }
}

/// A verifying key parsed from a `jwk`. Two variants because that's
/// the closed set this codebase uses for JWS verification; extend
/// here when a new algorithm lands.
#[derive(Debug, Clone, PartialEq)]
pub enum VerifyingKey {
    Ed25519(Ed25519VerifyingKey),
    EcdsaP256(EcdsaVerifyingKey),
}

impl VerifyingKey {
    /// JWS `alg` value matching the key's algorithm.
    pub fn alg(&self) -> &'static str {
        match self {
            Self::Ed25519(_) => ALG_EDDSA,
            Self::EcdsaP256(_) => ALG_ES256,
        }
    }

    /// Verifies `signature` over `signing_input`. Both `EdDSA` and
    /// `ES256` produce 64-byte signatures in JWS form (raw `R || S`
    /// for ES256), so a non-64 length is rejected up front rather
    /// than letting the underlying verifier fail with a less
    /// specific error.
    pub fn verify(&self, signing_input: &[u8], signature: &[u8]) -> Result<(), JwsVerifyError> {
        if signature.len() != 64 {
            return Err(JwsVerifyError::InvalidSignatureLength {
                expected: 64,
                actual: signature.len(),
            });
        }
        match self {
            Self::Ed25519(pk) => {
                let bytes: [u8; 64] = signature
                    .try_into()
                    .expect("length checked above; conversion is infallible");
                let sig = Ed25519Signature::from_bytes(&bytes);
                pk.verify(signing_input, &sig)
                    .map_err(|_| JwsVerifyError::SignatureMismatch)
            }
            Self::EcdsaP256(pk) => {
                use p256::ecdsa::signature::Verifier;
                let sig = EcdsaSignature::from_slice(signature)
                    .map_err(|_| JwsVerifyError::SignatureMismatch)?;
                pk.verify(signing_input, &sig)
                    .map_err(|_| JwsVerifyError::SignatureMismatch)
            }
        }
    }
}

/// Parses a typed [`PublicKeyJWK`] into a [`VerifyingKey`] usable
/// for JWS signature verification. Accepts only the two shapes JWS
/// callers in this codebase actually use:
///
/// - `OKPKey` with `crv = "Ed25519"`
/// - `ECKey`  with `crv = "P-256"`
impl TryFrom<&PublicKeyJWK> for VerifyingKey {
    type Error = JwsVerifyError;

    fn try_from(jwk: &PublicKeyJWK) -> Result<Self, Self::Error> {
        match jwk {
            PublicKeyJWK::OKP(k) if k.crv() == CURVE_ED25519 => {
                let x = URL_SAFE_NO_PAD
                    .decode(k.x())
                    .map_err(JwsVerifyError::JwkCoordinate)?;
                let arr: [u8; 32] = x.try_into().map_err(|v: Vec<u8>| {
                    JwsVerifyError::MalformedJwk(format!(
                        "`x` must decode to 32 bytes for Ed25519, got {}",
                        v.len()
                    ))
                })?;
                let vk =
                    Ed25519VerifyingKey::from_bytes(&arr).map_err(JwsVerifyError::Ed25519Key)?;
                Ok(VerifyingKey::Ed25519(vk))
            }
            PublicKeyJWK::EC(k) if k.crv() == CURVE_P256 => {
                let vk = EcdsaVerifyingKey::try_from(k).map_err(JwsVerifyError::P256Key)?;
                Ok(VerifyingKey::EcdsaP256(vk))
            }
            other => Err(JwsVerifyError::MalformedJwk(format!(
                "unsupported jwk: kty={kty}, crv={crv:?}",
                kty = other.kty(),
                crv = other.crv(),
            ))),
        }
    }
}

/// Parses an Ed25519 multikey (the only multikey type this codebase uses).
impl TryFrom<&PublicKeyMultibase> for VerifyingKey {
    type Error = JwsVerifyError;

    fn try_from(multibase: &PublicKeyMultibase) -> Result<Self, Self::Error> {
        let key =
            Ed25519VerifyingKey::try_from(multibase).map_err(JwsVerifyError::MalformedMultikey)?;
        Ok(VerifyingKey::Ed25519(key))
    }
}

/// The public key of a verification method, given as `publicKeyJwk` or
/// `publicKeyMultibase`.
impl TryFrom<&VerificationMethod> for VerifyingKey {
    type Error = JwsVerifyError;

    fn try_from(method: &VerificationMethod) -> Result<Self, Self::Error> {
        match method.public_key() {
            PublicKey::Jwk(jwk) => VerifyingKey::try_from(jwk.as_ref()),
            PublicKey::Multibase(multibase) => VerifyingKey::try_from(multibase),
        }
    }
}

/// One-shot verification of a JWS whose public key is embedded in
/// the header as `jwk`. `header` is the parsed JOSE header (a JSON
/// object with `alg` and `jwk` fields).
///
/// Combines `VerifyingKey::try_from(&PublicKeyJWK)` and
/// [`VerifyingKey::verify`] behind a single call; the lower-level
/// pieces stay public so callers that already have a
/// [`VerifyingKey`] (from a multikey or a DID-document lookup) can
/// skip parsing.
pub fn verify_with_embedded_jwk(
    header: &Value,
    signing_input: &[u8],
    signature: &[u8],
) -> Result<(), JwsVerifyError> {
    let alg = header
        .get("alg")
        .and_then(Value::as_str)
        .ok_or_else(|| JwsVerifyError::MalformedJwk("header missing `alg`".into()))?;
    if !SUPPORTED_ALGS.contains(&alg) {
        return Err(JwsVerifyError::UnsupportedAlg(alg.to_string()));
    }
    let jwk_value = header
        .get("jwk")
        .ok_or_else(|| JwsVerifyError::MalformedJwk("header missing `jwk`".into()))?;
    let jwk = PublicKeyJWK::try_from(jwk_value).map_err(JwsVerifyError::Jwk)?;
    let key = VerifyingKey::try_from(&jwk)?;
    if alg != key.alg() {
        return Err(JwsVerifyError::AlgKeyMismatch {
            alg: alg.to_string(),
            jwk_alg: key.alg(),
        });
    }
    key.verify(signing_input, signature)
}

#[derive(Debug)]
pub enum CompactJwsError {
    /// The text does not have three dot-separated segments.
    Shape { got: usize },
    /// A segment is not base64url without padding.
    Base64 {
        segment: &'static str,
        source: base64::DecodeError,
    },
    /// The header or the payload is not a JSON object.
    Json {
        segment: &'static str,
        source: serde_json::Error,
    },
}

impl fmt::Display for CompactJwsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Shape { got } => write!(f, "expected 3 dot-separated parts, got {got}"),
            Self::Base64 { segment, source } => write!(f, "{segment} not base64url: {source}"),
            Self::Json { segment, source } => write!(f, "{segment} not a JSON object: {source}"),
        }
    }
}

impl Error for CompactJwsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Shape { .. } => None,
            Self::Base64 { source, .. } => Some(source),
            Self::Json { source, .. } => Some(source),
        }
    }
}

/// A JWS in compact serialisation (`header.payload.signature`), split and
/// decoded but not verified.
///
/// Parsing checks the form only: three segments, base64url without
/// padding, and a JSON object as header and as payload. The signature
/// is the caller's to verify, over [`Self::signing_input`].
#[derive(Debug, Clone)]
pub struct CompactJws {
    pub header: Map<String, Value>,
    pub payload: Map<String, Value>,
    /// The bytes the signature covers: `<header>.<payload>` as received.
    pub signing_input: String,
    pub signature: Vec<u8>,
}

impl FromStr for CompactJws {
    type Err = CompactJwsError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let segments: Vec<&str> = text.trim().split('.').collect();
        let [header_b64, payload_b64, signature_b64] = segments[..] else {
            return Err(CompactJwsError::Shape {
                got: segments.len(),
            });
        };
        Ok(Self {
            header: decode_json_object("header", header_b64)?,
            payload: decode_json_object("payload", payload_b64)?,
            signing_input: format!("{header_b64}.{payload_b64}"),
            signature: decode_base64("signature", signature_b64)?,
        })
    }
}

/// Decodes only the header of a compact JWS, without looking at the
/// payload or the signature. Lets a caller reject a token on its header
/// (e.g. a wrong `typ`) before the rest is decoded.
pub fn decode_header(text: &str) -> Result<Map<String, Value>, CompactJwsError> {
    let segments: Vec<&str> = text.trim().split('.').collect();
    if segments.len() != 3 {
        return Err(CompactJwsError::Shape {
            got: segments.len(),
        });
    }
    decode_json_object("header", segments[0])
}

fn decode_base64(segment: &'static str, encoded: &str) -> Result<Vec<u8>, CompactJwsError> {
    URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|source| CompactJwsError::Base64 { segment, source })
}

fn decode_json_object(
    segment: &'static str,
    encoded: &str,
) -> Result<Map<String, Value>, CompactJwsError> {
    let bytes = decode_base64(segment, encoded)?;
    serde_json::from_slice(&bytes).map_err(|source| CompactJwsError::Json { segment, source })
}

/// A private key that signs a JWS: Ed25519 (`EdDSA`) or P-256 (`ES256`).
pub enum SigningKey {
    Ed25519(Ed25519SigningKey),
    EcdsaP256(EcdsaSigningKey),
}

impl SigningKey {
    /// The JWS `alg` of signatures made with this key.
    pub fn alg(&self) -> &'static str {
        match self {
            Self::Ed25519(_) => ALG_EDDSA,
            Self::EcdsaP256(_) => ALG_ES256,
        }
    }

    /// Signs `payload` as a compact JWS `<header>.<payload>.<signature>`
    /// whose header is `{"alg": <alg>, "kid": <kid>}`.
    pub fn sign_compact(&self, kid: &str, payload: &Value) -> String {
        let header = json!({ "alg": self.alg(), "kid": kid });
        // Serializing a serde_json::Value to bytes cannot fail.
        let header_bytes = serde_json::to_vec(&header).expect("a JSON value serializes");
        let payload_bytes = serde_json::to_vec(payload).expect("a JSON value serializes");
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header_bytes),
            URL_SAFE_NO_PAD.encode(payload_bytes)
        );
        let signature = match self {
            Self::Ed25519(key) => key.sign(signing_input.as_bytes()).to_bytes().to_vec(),
            Self::EcdsaP256(key) => {
                let signature: EcdsaSignature = key.sign(signing_input.as_bytes());
                signature.to_bytes().to_vec()
            }
        };
        format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use ed25519_dalek::SigningKey as Ed25519SigningKey;
    use p256::ecdsa::SigningKey as EcdsaSigningKey;
    use serde_json::json;

    // Deterministic test keys; both backends accept arbitrary 32-byte
    // values as scalars (no group-order edge cases at these constants).
    const ED25519_SEED: [u8; 32] = [7u8; 32];
    const ECDSA_SCALAR: [u8; 32] = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc,
        0xfe, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff, 0x01,
    ];

    fn ed25519_signer() -> Ed25519SigningKey {
        Ed25519SigningKey::from_bytes(&ED25519_SEED)
    }

    fn ecdsa_signer() -> EcdsaSigningKey {
        EcdsaSigningKey::from_slice(&ECDSA_SCALAR).expect("constant scalar is valid")
    }

    fn ed25519_jwk_value(pk: &Ed25519VerifyingKey) -> Value {
        let x_b64 = URL_SAFE_NO_PAD.encode(pk.to_bytes());
        json!({ "kty": "OKP", "crv": "Ed25519", "x": x_b64 })
    }

    fn ecdsa_jwk_value(pk: &EcdsaVerifyingKey) -> Value {
        let encoded = pk.to_encoded_point(false);
        let bytes = encoded.as_bytes();
        let x_b64 = URL_SAFE_NO_PAD.encode(&bytes[1..33]);
        let y_b64 = URL_SAFE_NO_PAD.encode(&bytes[33..65]);
        json!({ "kty": "EC", "crv": "P-256", "x": x_b64, "y": y_b64 })
    }

    fn parse_jwk(v: &Value) -> PublicKeyJWK {
        PublicKeyJWK::try_from(v).expect("fixture jwk parses")
    }

    #[test]
    fn ed25519_jwk_parses_and_verifies() {
        let signer = ed25519_signer();
        let jwk = parse_jwk(&ed25519_jwk_value(&signer.verifying_key()));
        let key = VerifyingKey::try_from(&jwk).unwrap();
        assert_eq!(key.alg(), "EdDSA");

        let signing_input = b"hello.world";
        let sig = signer.sign(signing_input);
        key.verify(signing_input, &sig.to_bytes()).unwrap();
    }

    #[test]
    fn ecdsa_p256_jwk_parses_and_verifies() {
        let signer = ecdsa_signer();
        let jwk = parse_jwk(&ecdsa_jwk_value(signer.verifying_key()));
        let key = VerifyingKey::try_from(&jwk).unwrap();
        assert_eq!(key.alg(), "ES256");

        let signing_input = b"hello.world";
        let sig: EcdsaSignature = signer.sign(signing_input);
        key.verify(signing_input, &sig.to_bytes()).unwrap();
    }

    #[test]
    fn verify_rejects_signature_over_different_input() {
        let signer = ed25519_signer();
        let jwk = parse_jwk(&ed25519_jwk_value(&signer.verifying_key()));
        let key = VerifyingKey::try_from(&jwk).unwrap();

        let sig = signer.sign(b"original");
        let err = key.verify(b"tampered", &sig.to_bytes()).unwrap_err();
        assert!(matches!(err, JwsVerifyError::SignatureMismatch));
    }

    #[test]
    fn verify_rejects_signature_of_wrong_length() {
        let signer = ed25519_signer();
        let jwk = parse_jwk(&ed25519_jwk_value(&signer.verifying_key()));
        let key = VerifyingKey::try_from(&jwk).unwrap();

        let err = key.verify(b"hi", &[0u8; 63]).unwrap_err();
        assert!(matches!(
            err,
            JwsVerifyError::InvalidSignatureLength {
                expected: 64,
                actual: 63
            }
        ));
    }

    #[test]
    fn try_from_jwk_rejects_x25519() {
        // X25519 OKP (an encryption key, not a signing key) must not
        // be accepted.
        let v = json!({ "kty": "OKP", "crv": "X25519", "x": URL_SAFE_NO_PAD.encode([0u8; 32]) });
        let jwk = parse_jwk(&v);
        let err = VerifyingKey::try_from(&jwk).unwrap_err();
        assert!(matches!(err, JwsVerifyError::MalformedJwk(_)));
    }

    #[test]
    fn try_from_jwk_rejects_p384() {
        let v = json!({
            "kty": "EC",
            "crv": "P-384",
            "x": URL_SAFE_NO_PAD.encode([0u8; 48]),
            "y": URL_SAFE_NO_PAD.encode([0u8; 48]),
        });
        let jwk = parse_jwk(&v);
        let err = VerifyingKey::try_from(&jwk).unwrap_err();
        assert!(matches!(err, JwsVerifyError::MalformedJwk(_)));
    }

    #[test]
    fn verify_with_embedded_jwk_happy_path_eddsa() {
        let signer = ed25519_signer();
        let header = json!({
            "alg": "EdDSA",
            "jwk": ed25519_jwk_value(&signer.verifying_key()),
        });
        let signing_input = b"a.b";
        let sig = signer.sign(signing_input);
        verify_with_embedded_jwk(&header, signing_input, &sig.to_bytes()).unwrap();
    }

    #[test]
    fn verify_with_embedded_jwk_happy_path_es256() {
        let signer = ecdsa_signer();
        let header = json!({
            "alg": "ES256",
            "jwk": ecdsa_jwk_value(signer.verifying_key()),
        });
        let signing_input = b"a.b";
        let sig: EcdsaSignature = signer.sign(signing_input);
        verify_with_embedded_jwk(&header, signing_input, &sig.to_bytes()).unwrap();
    }

    #[test]
    fn verify_with_embedded_jwk_rejects_unsupported_alg() {
        let signer = ed25519_signer();
        let header = json!({
            "alg": "RS256",
            "jwk": ed25519_jwk_value(&signer.verifying_key()),
        });
        let err = verify_with_embedded_jwk(&header, b"a.b", &[0u8; 64]).unwrap_err();
        assert!(matches!(err, JwsVerifyError::UnsupportedAlg(_)));
    }

    #[test]
    fn verify_with_embedded_jwk_rejects_alg_key_mismatch() {
        // alg=ES256 but the jwk is an Ed25519 OKP key.
        let signer = ed25519_signer();
        let header = json!({
            "alg": "ES256",
            "jwk": ed25519_jwk_value(&signer.verifying_key()),
        });
        let err = verify_with_embedded_jwk(&header, b"a.b", &[0u8; 64]).unwrap_err();
        assert!(matches!(err, JwsVerifyError::AlgKeyMismatch { .. }));
    }

    #[test]
    fn verify_with_embedded_jwk_rejects_missing_alg() {
        let signer = ed25519_signer();
        let header = json!({ "jwk": ed25519_jwk_value(&signer.verifying_key()) });
        let err = verify_with_embedded_jwk(&header, b"a.b", &[0u8; 64]).unwrap_err();
        assert!(matches!(err, JwsVerifyError::MalformedJwk(_)));
    }

    #[test]
    fn verify_with_embedded_jwk_rejects_missing_jwk() {
        let header = json!({ "alg": "EdDSA" });
        let err = verify_with_embedded_jwk(&header, b"a.b", &[0u8; 64]).unwrap_err();
        assert!(matches!(err, JwsVerifyError::MalformedJwk(_)));
    }

    fn compact(header: &Value, payload: &Value, signature: &[u8]) -> String {
        format!(
            "{}.{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(header).unwrap()),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap()),
            URL_SAFE_NO_PAD.encode(signature)
        )
    }

    #[test]
    fn compact_jws_decodes_all_three_parts() {
        let text = compact(&json!({"alg": "ES256"}), &json!({"sub": "x"}), &[7; 64]);
        let jws: CompactJws = text.parse().unwrap();
        assert_eq!(jws.header["alg"], "ES256");
        assert_eq!(jws.payload["sub"], "x");
        assert_eq!(jws.signature, vec![7; 64]);
        let (signing_input, _) = text.rsplit_once('.').unwrap();
        assert_eq!(jws.signing_input, signing_input);
    }

    #[test]
    fn compact_jws_rejects_the_wrong_number_of_parts() {
        assert!(matches!(
            "only.two".parse::<CompactJws>(),
            Err(CompactJwsError::Shape { got: 2 })
        ));
    }

    #[test]
    fn compact_jws_names_the_segment_that_is_not_base64url() {
        assert!(matches!(
            "!!.e30.e30".parse::<CompactJws>(),
            Err(CompactJwsError::Base64 {
                segment: "header",
                ..
            })
        ));
        assert!(matches!(
            "e30.e30.~~".parse::<CompactJws>(),
            Err(CompactJwsError::Base64 {
                segment: "signature",
                ..
            })
        ));
    }

    #[test]
    fn compact_jws_rejects_a_payload_that_is_not_an_object() {
        let text = compact(&json!({}), &json!([1, 2]), &[0; 64]);
        assert!(matches!(
            text.parse::<CompactJws>(),
            Err(CompactJwsError::Json {
                segment: "payload",
                ..
            })
        ));
    }

    #[test]
    fn decode_header_ignores_an_undecodable_signature() {
        let header = decode_header("e30.e30.~~").unwrap();
        assert!(header.is_empty());
    }

    fn ed25519_method(public_key: PublicKey) -> VerificationMethod {
        VerificationMethod::new(
            "did:webvh:abc:example.com#key-1".into(),
            "Multikey".into(),
            "did:webvh:abc:example.com".into(),
            public_key,
        )
    }

    #[test]
    fn verification_method_with_a_multikey_gives_an_ed25519_key() {
        let signing = Ed25519SigningKey::from_bytes(&ED25519_SEED);
        let multibase = PublicKeyMultibase::from_ed25519_bytes(signing.verifying_key().as_bytes());
        let method = ed25519_method(PublicKey::Multibase(multibase));
        assert_eq!(
            VerifyingKey::try_from(&method).unwrap(),
            VerifyingKey::Ed25519(signing.verifying_key())
        );
    }

    #[test]
    fn multikey_that_is_not_ed25519_is_rejected() {
        let multibase = PublicKeyMultibase::new(vec![0x12, 0x00, 1, 2, 3]);
        assert!(matches!(
            VerifyingKey::try_from(&multibase),
            Err(JwsVerifyError::MalformedMultikey(_))
        ));
    }

    #[test]
    fn sign_compact_produces_a_jws_the_key_verifies() {
        let keys = [
            SigningKey::Ed25519(Ed25519SigningKey::from_bytes(&[7; 32])),
            SigningKey::EcdsaP256(EcdsaSigningKey::from_slice(&[7; 32]).unwrap()),
        ];
        for key in keys {
            let jwt = key.sign_compact("did:example:issuer#key-1", &json!({ "nonce": "n" }));
            let jws = CompactJws::from_str(&jwt).unwrap();
            assert_eq!(jws.header["alg"], key.alg());
            assert_eq!(jws.header["kid"], "did:example:issuer#key-1");
            assert_eq!(jws.payload["nonce"], "n");
            let verifying_key = match &key {
                SigningKey::Ed25519(signing) => VerifyingKey::Ed25519(signing.verifying_key()),
                SigningKey::EcdsaP256(signing) => VerifyingKey::EcdsaP256(*signing.verifying_key()),
            };
            verifying_key
                .verify(jws.signing_input.as_bytes(), &jws.signature)
                .unwrap();
        }
    }
}
