//! Public keys in DID documents.
//!
//! A [`PublicKey`] is either a [`PublicKeyJwk`] (RFC 7517 and 7518) or a [`PublicKeyMultibase`]. To
//! verify a signature with one, convert it to a [`VerifyingKey`][crate::jws::VerifyingKey]. See
//! [`P256PublicKey`] and [`PublicKeyMultibase::from_ed25519_bytes`] for examples with the two key
//! types of SWIYU.

use ed25519_dalek::VerifyingKey as Ed25519VerifyingKey;
use p256::ecdsa::{Error as EcdsaError, VerifyingKey as EcdsaVerifyingKey};
use serde_json::{Map, Value, json};
use std::fmt;
use std::str::FromStr;

use super::DIDDocError;

/// JWK `crv` of P-256 keys.
pub const CURVE_P256: &str = "P-256";
/// JWK `crv` of Ed25519 keys.
pub const CURVE_ED25519: &str = "Ed25519";
use crate::multibase::{decode_base58btc, encode_base58btc};

/// Intended use of a JWK key (RFC 7517 §4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyUse {
    /// Key is used for digital signature or MAC operations (`"sig"`).
    Sig,
    /// Key is used for encryption operations (`"enc"`).
    Enc,
}

impl FromStr for KeyUse {
    type Err = DIDDocError;

    fn from_str(s: &str) -> Result<Self, DIDDocError> {
        match s {
            "sig" => Ok(Self::Sig),
            "enc" => Ok(Self::Enc),
            other => Err(DIDDocError::InvalidFormat(format!(
                "unknown key use '{other}'; expected 'sig' or 'enc'"
            ))),
        }
    }
}

impl fmt::Display for KeyUse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Sig => "sig",
            Self::Enc => "enc",
        })
    }
}

/// The reason why an [`EcKey`] is not a P-256 public key.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum EcKeyError {
    /// The key's curve is not P-256.
    #[error("unsupported curve '{0}' (expected 'P-256')")]
    UnsupportedCurve(String),
    /// `x` or `y` is not valid base64url.
    #[error("JWK '{component}' not base64url: {source}")]
    InvalidCoordinate {
        /// The name of the coordinate, `x` or `y`.
        component: &'static str,
        /// The underlying error.
        #[source]
        source: base64::DecodeError,
    },
    /// SEC1 decoding rejected the public point (wrong length, point not on curve, etc.).
    #[error("invalid P-256 public key: {0}")]
    InvalidPublicKey(#[source] EcdsaError),
}

/// Elliptic Curve public key (`kty = "EC"`). Curves: "P-256", "P-384", "P-521".
///
/// See [`P256PublicKey`] for how to get the coordinates of a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcKey {
    crv: String,
    x: String,
    y: String,
    use_: Option<KeyUse>,
    key_ops: Option<Vec<String>>,
    alg: Option<String>,
    kid: Option<String>,
}

impl EcKey {
    /// Creates an EC public key. `crv` is the curve name (e.g. `"P-256"`), `x` and `y` are the
    /// base64url-encoded public point coordinates.
    pub fn new(crv: String, x: String, y: String) -> Self {
        Self {
            crv,
            x,
            y,
            use_: None,
            key_ops: None,
            alg: None,
            kid: None,
        }
    }

    /// Creates a P-256 EC public key from raw coordinate bytes.
    ///
    /// `x_bytes` and `y_bytes` are the 32-byte big-endian coordinates of the
    /// uncompressed public point, as obtained from
    /// `p256::ecdsa::VerifyingKey::to_sec1_point(false)`.
    /// Both coordinates are base64url-encoded without padding per [RFC 7518 §6.2][rfc7518].
    ///
    /// [rfc7518]: https://www.rfc-editor.org/rfc/rfc7518#section-6.2
    ///
    /// # See also
    ///
    /// [`EcKey::with_kid`] to set the key ID after construction.
    pub fn from_p256_coordinates(x_bytes: &[u8; 32], y_bytes: &[u8; 32]) -> Self {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
        Self::new(
            CURVE_P256.into(),
            URL_SAFE_NO_PAD.encode(x_bytes),
            URL_SAFE_NO_PAD.encode(y_bytes),
        )
    }

    /// The name of the curve, e.g. `P-256` or `Ed25519`.
    pub fn crv(&self) -> &str {
        &self.crv
    }

    /// The base64url-encoded x coordinate.
    pub fn x(&self) -> &str {
        &self.x
    }

    /// The base64url-encoded y coordinate.
    pub fn y(&self) -> &str {
        &self.y
    }

    /// Returns the intended use of the key. Corresponds to the `use` field in RFC 7517 §4.2.
    pub fn use_(&self) -> Option<KeyUse> {
        self.use_
    }

    /// Returns the permitted key operations (e.g. `"sign"`, `"verify"`, `"encrypt"`).
    /// Corresponds to the `key_ops` field in RFC 7517 §4.3.
    pub fn key_ops(&self) -> Option<&[String]> {
        self.key_ops.as_deref()
    }

    /// Returns the intended algorithm for use with the key (e.g. `"EdDSA"`, `"ES256"`, `"RS256"`).
    /// Corresponds to the `alg` field in RFC 7517 §4.4.
    pub fn alg(&self) -> Option<&str> {
        self.alg.as_deref()
    }

    /// Returns the key ID, which identifies a specific key within a key set.
    /// Corresponds to the `kid` field in RFC 7517 §4.5.
    pub fn kid(&self) -> Option<&str> {
        self.kid.as_deref()
    }

    /// Sets the key ID.
    pub fn with_kid(mut self, kid: String) -> Self {
        self.kid = Some(kid);
        self
    }
}

impl TryFrom<&Map<String, Value>> for EcKey {
    type Error = DIDDocError;

    fn try_from(obj: &Map<String, Value>) -> Result<Self, DIDDocError> {
        Ok(Self {
            crv: super::required_string(obj, "crv")?,
            x: super::required_string(obj, "x")?,
            y: super::required_string(obj, "y")?,
            use_: parse_key_use(obj)?,
            key_ops: super::optional_string_array(obj, "key_ops")?,
            alg: super::optional_string(obj, "alg")?,
            kid: super::optional_string(obj, "kid")?,
        })
    }
}

impl From<EcKey> for Value {
    fn from(key: EcKey) -> Self {
        let mut map = Map::new();
        map.insert("kty".into(), json!("EC"));
        map.insert("crv".into(), Value::String(key.crv));
        map.insert("x".into(), Value::String(key.x));
        map.insert("y".into(), Value::String(key.y));
        insert_jwk_optional_fields(&mut map, &key.use_, &key.key_ops, &key.alg, &key.kid);
        Value::Object(map)
    }
}

/// Decodes a JWK EC key as a `p256::ecdsa::VerifyingKey`.
///
/// Returns [`EcKeyError::UnsupportedCurve`] if `crv` is not `"P-256"`,
/// [`EcKeyError::InvalidCoordinate`] if `x` or `y` is not valid base64url,
/// and [`EcKeyError::InvalidPublicKey`] if the SEC1 uncompressed point is
/// rejected by the `p256` crate (wrong length, point not on curve, etc.).
impl TryFrom<&EcKey> for EcdsaVerifyingKey {
    type Error = EcKeyError;

    fn try_from(key: &EcKey) -> Result<Self, Self::Error> {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

        if key.crv != CURVE_P256 {
            return Err(EcKeyError::UnsupportedCurve(key.crv.clone()));
        }
        let x_bytes =
            URL_SAFE_NO_PAD
                .decode(&key.x)
                .map_err(|source| EcKeyError::InvalidCoordinate {
                    component: "x",
                    source,
                })?;
        let y_bytes =
            URL_SAFE_NO_PAD
                .decode(&key.y)
                .map_err(|source| EcKeyError::InvalidCoordinate {
                    component: "y",
                    source,
                })?;
        let mut sec1 = Vec::with_capacity(1 + x_bytes.len() + y_bytes.len());
        sec1.push(0x04); // uncompressed-point prefix
        sec1.extend_from_slice(&x_bytes);
        sec1.extend_from_slice(&y_bytes);
        EcdsaVerifyingKey::from_sec1_bytes(&sec1).map_err(EcKeyError::InvalidPublicKey)
    }
}

/// Octet Key Pair public key (`kty = "OKP"`). Curves: "Ed25519", "X25519".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OkpKey {
    crv: String,
    x: String,
    use_: Option<KeyUse>,
    key_ops: Option<Vec<String>>,
    alg: Option<String>,
    kid: Option<String>,
}

impl OkpKey {
    /// Creates an OKP public key. `crv` is the curve name (e.g. `"Ed25519"`), `x` is the
    /// base64url-encoded public key value.
    pub fn new(crv: String, x: String) -> Self {
        Self {
            crv,
            x,
            use_: None,
            key_ops: None,
            alg: None,
            kid: None,
        }
    }

    /// Creates an Ed25519 OKP public key from the raw 32-byte key material.
    ///
    /// `key_bytes` are the compressed public key bytes as returned by
    /// `ed25519_dalek::VerifyingKey::as_bytes()`. The value is base64url-encoded
    /// without padding per [RFC 8037 §2][rfc8037].
    ///
    /// [rfc8037]: https://www.rfc-editor.org/rfc/rfc8037#section-2
    pub fn from_ed25519_bytes(key_bytes: &[u8; 32]) -> Self {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
        Self::new(CURVE_ED25519.into(), URL_SAFE_NO_PAD.encode(key_bytes))
    }

    /// The name of the curve, e.g. `P-256` or `Ed25519`.
    pub fn crv(&self) -> &str {
        &self.crv
    }

    /// The base64url-encoded public key.
    pub fn x(&self) -> &str {
        &self.x
    }

    /// Returns the intended use of the key. Corresponds to the `use` field in RFC 7517 §4.2.
    pub fn use_(&self) -> Option<KeyUse> {
        self.use_
    }

    /// Returns the permitted key operations (e.g. `"sign"`, `"verify"`, `"encrypt"`).
    /// Corresponds to the `key_ops` field in RFC 7517 §4.3.
    pub fn key_ops(&self) -> Option<&[String]> {
        self.key_ops.as_deref()
    }

    /// Returns the intended algorithm for use with the key (e.g. `"EdDSA"`, `"ES256"`, `"RS256"`).
    /// Corresponds to the `alg` field in RFC 7517 §4.4.
    pub fn alg(&self) -> Option<&str> {
        self.alg.as_deref()
    }

    /// Returns the key ID, which identifies a specific key within a key set.
    /// Corresponds to the `kid` field in RFC 7517 §4.5.
    pub fn kid(&self) -> Option<&str> {
        self.kid.as_deref()
    }
}

impl TryFrom<&Map<String, Value>> for OkpKey {
    type Error = DIDDocError;

    fn try_from(obj: &Map<String, Value>) -> Result<Self, DIDDocError> {
        Ok(Self {
            crv: super::required_string(obj, "crv")?,
            x: super::required_string(obj, "x")?,
            use_: parse_key_use(obj)?,
            key_ops: super::optional_string_array(obj, "key_ops")?,
            alg: super::optional_string(obj, "alg")?,
            kid: super::optional_string(obj, "kid")?,
        })
    }
}

impl From<OkpKey> for Value {
    fn from(key: OkpKey) -> Self {
        let mut map = Map::new();
        map.insert("kty".into(), json!("OKP"));
        map.insert("crv".into(), Value::String(key.crv));
        map.insert("x".into(), Value::String(key.x));
        insert_jwk_optional_fields(&mut map, &key.use_, &key.key_ops, &key.alg, &key.kid);
        Value::Object(map)
    }
}

/// RSA public key (`kty = "RSA"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsaKey {
    n: String,
    e: String,
    use_: Option<KeyUse>,
    key_ops: Option<Vec<String>>,
    alg: Option<String>,
    kid: Option<String>,
}

impl RsaKey {
    /// Creates an RSA public key. `n` is the base64url-encoded modulus and `e` the public exponent.
    pub fn new(n: String, e: String) -> Self {
        Self {
            n,
            e,
            use_: None,
            key_ops: None,
            alg: None,
            kid: None,
        }
    }

    /// Returns the RSA modulus (base64url-encoded).
    pub fn n(&self) -> &str {
        &self.n
    }

    /// Returns the RSA public exponent (base64url-encoded).
    pub fn e(&self) -> &str {
        &self.e
    }

    /// Returns the intended use of the key. Corresponds to the `use` field in RFC 7517 §4.2.
    pub fn use_(&self) -> Option<KeyUse> {
        self.use_
    }

    /// Returns the permitted key operations (e.g. `"sign"`, `"verify"`, `"encrypt"`).
    /// Corresponds to the `key_ops` field in RFC 7517 §4.3.
    pub fn key_ops(&self) -> Option<&[String]> {
        self.key_ops.as_deref()
    }

    /// Returns the intended algorithm for use with the key (e.g. `"EdDSA"`, `"ES256"`, `"RS256"`).
    /// Corresponds to the `alg` field in RFC 7517 §4.4.
    pub fn alg(&self) -> Option<&str> {
        self.alg.as_deref()
    }

    /// Returns the key ID, which identifies a specific key within a key set.
    /// Corresponds to the `kid` field in RFC 7517 §4.5.
    pub fn kid(&self) -> Option<&str> {
        self.kid.as_deref()
    }
}

impl TryFrom<&Map<String, Value>> for RsaKey {
    type Error = DIDDocError;

    fn try_from(obj: &Map<String, Value>) -> Result<Self, DIDDocError> {
        Ok(Self {
            n: super::required_string(obj, "n")?,
            e: super::required_string(obj, "e")?,
            use_: parse_key_use(obj)?,
            key_ops: super::optional_string_array(obj, "key_ops")?,
            alg: super::optional_string(obj, "alg")?,
            kid: super::optional_string(obj, "kid")?,
        })
    }
}

impl From<RsaKey> for Value {
    fn from(key: RsaKey) -> Self {
        let mut map = Map::new();
        map.insert("kty".into(), json!("RSA"));
        map.insert("n".into(), Value::String(key.n));
        map.insert("e".into(), Value::String(key.e));
        insert_jwk_optional_fields(&mut map, &key.use_, &key.key_ops, &key.alg, &key.kid);
        Value::Object(map)
    }
}

/// Public key in JWK format (RFC 7517/7518), public key material only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicKeyJwk {
    /// An elliptic curve key, e.g. P-256.
    Ec(EcKey),
    /// An octet key pair, e.g. Ed25519.
    Okp(OkpKey),
    /// An RSA key.
    Rsa(RsaKey),
}

impl PublicKeyJwk {
    /// Creates an EC public key. `crv` is the curve name (e.g. `"P-256"`), `x` and `y` are the
    /// base64url-encoded public point coordinates.
    pub fn new_ec(crv: String, x: String, y: String) -> Self {
        Self::Ec(EcKey::new(crv, x, y))
    }

    /// Creates an OKP public key. `crv` is the curve name (e.g. `"Ed25519"`), `x` is the
    /// base64url-encoded public key value.
    pub fn new_okp(crv: String, x: String) -> Self {
        Self::Okp(OkpKey::new(crv, x))
    }

    /// Creates an RSA public key. `n` is the base64url-encoded modulus and `e` the public exponent.
    pub fn new_rsa(n: String, e: String) -> Self {
        Self::Rsa(RsaKey::new(n, e))
    }

    /// Returns the key type: `"EC"`, `"OKP"`, or `"RSA"`.
    pub fn kty(&self) -> &str {
        match self {
            Self::Ec(_) => "EC",
            Self::Okp(_) => "OKP",
            Self::Rsa(_) => "RSA",
        }
    }

    /// Returns the curve name. Present for EC and OKP keys; `None` for RSA.
    pub fn crv(&self) -> Option<&str> {
        match self {
            Self::Ec(key) => Some(key.crv()),
            Self::Okp(key) => Some(key.crv()),
            Self::Rsa(_) => None,
        }
    }

    /// Returns the x coordinate / public key value. Present for EC and OKP keys; `None` for RSA.
    pub fn x(&self) -> Option<&str> {
        match self {
            Self::Ec(key) => Some(key.x()),
            Self::Okp(key) => Some(key.x()),
            Self::Rsa(_) => None,
        }
    }

    /// Returns the y coordinate. Present for EC keys only.
    pub fn y(&self) -> Option<&str> {
        match self {
            Self::Ec(key) => Some(key.y()),
            _ => None,
        }
    }

    /// Returns the RSA modulus. Present for RSA keys only.
    pub fn n(&self) -> Option<&str> {
        match self {
            Self::Rsa(key) => Some(key.n()),
            _ => None,
        }
    }

    /// Returns the RSA public exponent. Present for RSA keys only.
    pub fn e(&self) -> Option<&str> {
        match self {
            Self::Rsa(key) => Some(key.e()),
            _ => None,
        }
    }

    /// Returns the intended use of the key. Corresponds to the `use` field in RFC 7517 §4.2.
    pub fn use_(&self) -> Option<KeyUse> {
        match self {
            Self::Ec(key) => key.use_(),
            Self::Okp(key) => key.use_(),
            Self::Rsa(key) => key.use_(),
        }
    }

    /// Returns the permitted key operations (e.g. `"sign"`, `"verify"`, `"encrypt"`).
    /// Corresponds to the `key_ops` field in RFC 7517 §4.3.
    pub fn key_ops(&self) -> Option<&[String]> {
        match self {
            Self::Ec(key) => key.key_ops(),
            Self::Okp(key) => key.key_ops(),
            Self::Rsa(key) => key.key_ops(),
        }
    }

    /// Returns the intended algorithm for use with the key (e.g. `"EdDSA"`, `"ES256"`, `"RS256"`).
    /// Corresponds to the `alg` field in RFC 7517 §4.4.
    pub fn alg(&self) -> Option<&str> {
        match self {
            Self::Ec(key) => key.alg(),
            Self::Okp(key) => key.alg(),
            Self::Rsa(key) => key.alg(),
        }
    }

    /// Returns the key ID, which identifies a specific key within a key set.
    /// Corresponds to the `kid` field in RFC 7517 §4.5.
    pub fn kid(&self) -> Option<&str> {
        match self {
            Self::Ec(key) => key.kid(),
            Self::Okp(key) => key.kid(),
            Self::Rsa(key) => key.kid(),
        }
    }
}

impl From<PublicKeyJwk> for Value {
    fn from(jwk: PublicKeyJwk) -> Self {
        match jwk {
            PublicKeyJwk::Ec(key) => Value::from(key),
            PublicKeyJwk::Okp(key) => Value::from(key),
            PublicKeyJwk::Rsa(key) => Value::from(key),
        }
    }
}

/// Parses a JWK public key from its JSON representation (RFC 7517).
///
/// The `kty` field determines which variant is returned. Key-type-specific
/// fields (`crv`, `x`, `y` for EC/OKP; `n`, `e` for RSA) are required and
/// produce an error if absent. Returns [`DIDDocError::InvalidFormat`] for
/// an unrecognised `kty`.
///
/// # Example
///
/// ```
/// # use std::error::Error;
/// #
/// # fn main() -> Result<(), Box<dyn Error>> {
/// use serde_json::json;
/// use swiyu_core::diddoc::{DIDDocError, PublicKeyJwk};
///
/// let v = json!({
///     "kty": "OKP",
///     "crv": "Ed25519",
///     "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
/// });
/// let jwk = PublicKeyJwk::try_from(&v)?;
/// assert_eq!(jwk.kty(), "OKP");
/// assert_eq!(jwk.crv(), Some("Ed25519"));
///
/// let bad = json!({ "kty": "oct", "k": "secret" });
/// assert!(matches!(PublicKeyJwk::try_from(&bad), Err(DIDDocError::InvalidFormat(_))));
/// #
/// #     Ok(())
/// # }
/// ```
impl TryFrom<&Value> for PublicKeyJwk {
    type Error = DIDDocError;

    fn try_from(v: &Value) -> Result<Self, Self::Error> {
        let obj = v.as_object().ok_or_else(|| {
            DIDDocError::InvalidFieldType("publicKeyJwk must be a JSON object".into())
        })?;
        let kty = super::required_string(obj, "kty")?;
        match kty.as_str() {
            "EC" => Ok(Self::Ec(EcKey::try_from(obj)?)),
            "OKP" => Ok(Self::Okp(OkpKey::try_from(obj)?)),
            "RSA" => Ok(Self::Rsa(RsaKey::try_from(obj)?)),
            other => Err(DIDDocError::InvalidFormat(format!(
                "unsupported JWK key type '{other}'; expected 'EC', 'OKP', or 'RSA'"
            ))),
        }
    }
}

const MULTICODEC_ED25519: [u8; 2] = [0xed, 0x01];

/// Public key encoded as a multibase string. Only base58btc encoding (prefix `z`) is supported,
/// as used by `Ed25519VerificationKey2020` and similar suites in DID documents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKeyMultibase {
    key: Vec<u8>,
}

impl PublicKeyMultibase {
    /// Creates a `PublicKeyMultibase` from raw key bytes. `key` must be the decoded key data
    /// without any multibase prefix.
    pub fn new(key: Vec<u8>) -> Self {
        Self { key }
    }

    /// Creates a `PublicKeyMultibase` for an Ed25519 public key by prefixing the 32-byte
    /// raw key with the Ed25519 multicodec identifier (`0xed 0x01`). Its string form is the
    /// [multikey][multikey] of the key.
    ///
    /// [multikey]: https://www.w3.org/TR/vc-di-eddsa/
    ///
    /// # Example
    ///
    /// ```
    /// use swiyu_core::diddoc::PublicKeyMultibase;
    ///
    /// // In practice, key_bytes comes from Ed25519VerifyingKey::as_bytes().
    /// let key_bytes: [u8; 32] = [
    ///     0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7,
    ///     0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    ///     0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25,
    ///     0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
    /// ];
    /// let multikey = PublicKeyMultibase::from_ed25519_bytes(&key_bytes).to_string();
    /// assert_eq!(multikey, "z6MktwupdmLXVVqTzCw4i46r4uGyosGXRnR3XjN4Zq7oMMsw");
    /// ```
    pub fn from_ed25519_bytes(key_bytes: &[u8; 32]) -> Self {
        let mut bytes = Vec::with_capacity(MULTICODEC_ED25519.len() + key_bytes.len());
        bytes.extend_from_slice(&MULTICODEC_ED25519);
        bytes.extend_from_slice(key_bytes);
        Self { key: bytes }
    }

    /// The decoded bytes, including the multicodec identifier of the key type.
    pub fn raw_key(&self) -> &[u8] {
        &self.key
    }
}

/// Parses a multibase-encoded public key string. Only the `z` prefix (base58btc) is supported.
impl FromStr for PublicKeyMultibase {
    type Err = DIDDocError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let key = decode_base58btc(s).map_err(DIDDocError::Multibase)?;
        Ok(Self { key })
    }
}

impl fmt::Display for PublicKeyMultibase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&encode_base58btc(&self.key))
    }
}

/// Decodes an Ed25519 multikey: the Ed25519 multicodec identifier (`0xed 0x01`)
/// followed by the 32-byte raw public key.
impl TryFrom<&PublicKeyMultibase> for Ed25519VerifyingKey {
    type Error = DIDDocError;

    fn try_from(multibase: &PublicKeyMultibase) -> Result<Self, Self::Error> {
        let Some(key_bytes) = multibase.key.strip_prefix(&MULTICODEC_ED25519) else {
            return Err(DIDDocError::InvalidFormat(
                "multikey is not Ed25519 (multicodec prefix is not 0xed01)".into(),
            ));
        };
        let key_bytes: [u8; 32] = key_bytes.try_into().map_err(|_| {
            DIDDocError::InvalidFormat(format!(
                "Ed25519 multikey must hold a 32-byte key, got {} bytes",
                key_bytes.len()
            ))
        })?;
        Ed25519VerifyingKey::from_bytes(&key_bytes).map_err(|error| {
            DIDDocError::InvalidFormat(format!("invalid Ed25519 verifying key: {error}"))
        })
    }
}

/// Affine coordinates of an uncompressed P-256 public key.
///
/// Each component is 32 bytes, the field size of the curve. This is
/// the raw form used by the JWK `x` and `y` parameters (after
/// base64url encoding) for the `Authentication` and `Assertion`
/// keys embedded in DID documents. The `Authorized` key uses
/// Ed25519 and is encoded as a multikey string instead — see
/// [`from_ed25519_bytes`][PublicKeyMultibase::from_ed25519_bytes].
///
/// Whether the coordinates are a point on the curve is not checked.
///
/// ```
/// # use std::error::Error;
/// #
/// # fn main() -> Result<(), Box<dyn Error>> {
/// use swiyu_core::diddoc::public_keys::P256PublicKey;
/// use swiyu_core::p256::ecdsa::SigningKey;
///
/// // Use a random key in practice.
/// let signing_key = SigningKey::from_slice(&[7; 32])?;
/// let public_key = P256PublicKey::from(signing_key.verifying_key());
/// #
/// #     Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct P256PublicKey {
    /// The x coordinate, big-endian.
    pub x: [u8; 32],
    /// The y coordinate, big-endian.
    pub y: [u8; 32],
}

impl From<&EcdsaVerifyingKey> for P256PublicKey {
    fn from(key: &EcdsaVerifyingKey) -> Self {
        let point = key.to_sec1_point(false);
        // A valid key is never the point at infinity, the only one without coordinates.
        Self {
            x: (*point.x().expect("an uncompressed point has x")).into(),
            y: (*point.y().expect("an uncompressed point has y")).into(),
        }
    }
}

/// The public key material of a verification method.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicKey {
    /// Public key in JWK format (RFC 7517). Must not contain private key material.
    Jwk(Box<PublicKeyJwk>),
    /// Public key as a base58btc multibase string (prefix `z`).
    Multibase(PublicKeyMultibase),
}

fn parse_key_use(obj: &Map<String, Value>) -> Result<Option<KeyUse>, DIDDocError> {
    match obj.get("use") {
        None => Ok(None),
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| DIDDocError::InvalidFieldType("'use' must be a string".into()))?;
            Ok(Some(KeyUse::from_str(s)?))
        }
    }
}

fn insert_jwk_optional_fields(
    map: &mut Map<String, Value>,
    use_: &Option<KeyUse>,
    key_ops: &Option<Vec<String>>,
    alg: &Option<String>,
    kid: &Option<String>,
) {
    if let Some(v) = use_ {
        map.insert("use".into(), json!(v.to_string()));
    }
    if let Some(v) = key_ops {
        map.insert("key_ops".into(), json!(v));
    }
    if let Some(v) = alg {
        map.insert("alg".into(), json!(v));
    }
    if let Some(v) = kid {
        map.insert("kid".into(), json!(v));
    }
}

#[cfg(test)]
mod tests {
    use super::super::DIDDocError;
    use super::*;
    use crate::multibase::MultibaseError;
    use ed25519_dalek::SigningKey as Ed25519SigningKey;
    use serde_json::json;

    #[test]
    fn ed25519_multikey_encoding() {
        let key_bytes = [0x42u8; 32];
        let multikey = PublicKeyMultibase::from_ed25519_bytes(&key_bytes).to_string();

        assert!(multikey.starts_with('z'));

        let decoded = bs58::decode(&multikey[1..]).into_vec().unwrap();
        assert_eq!(&decoded[..2], &[0xed, 0x01]);
        assert_eq!(&decoded[2..], &key_bytes);
    }

    #[test]
    fn ed25519_multikey_decodes_to_the_encoded_key() {
        let key = Ed25519SigningKey::from_bytes(&[7u8; 32]).verifying_key();
        let multikey = PublicKeyMultibase::from_ed25519_bytes(key.as_bytes()).to_string();

        let multibase = PublicKeyMultibase::from_str(&multikey).unwrap();
        let expected_bytes = [&MULTICODEC_ED25519[..], key.as_bytes()].concat();
        assert_eq!(multibase.raw_key(), expected_bytes);
        let decoded = Ed25519VerifyingKey::try_from(&multibase).unwrap();
        assert_eq!(decoded, key);
    }

    #[test]
    fn multikey_with_another_multicodec_is_not_an_ed25519_key() {
        let mut bytes = vec![0x80, 0x24];
        bytes.extend_from_slice(&[0x42u8; 32]);
        let multibase = PublicKeyMultibase::new(bytes);
        assert!(Ed25519VerifyingKey::try_from(&multibase).is_err());
    }

    #[test]
    fn ed25519_multikey_with_a_truncated_key_is_rejected() {
        let mut bytes = MULTICODEC_ED25519.to_vec();
        bytes.extend_from_slice(&[0x42u8; 31]);
        let multibase = PublicKeyMultibase::new(bytes);
        assert!(Ed25519VerifyingKey::try_from(&multibase).is_err());
    }

    #[test]
    fn ec_key_from_p256_coordinates() {
        let key = EcKey::from_p256_coordinates(&[0x01u8; 32], &[0x02u8; 32]);
        assert_eq!(key.crv(), "P-256");
        assert_eq!(key.x(), "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE");
        assert_eq!(key.y(), "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI");
        assert_eq!(key.kid(), None);
    }

    #[test]
    fn ec_key_with_kid() {
        let key = EcKey::from_p256_coordinates(&[0x01u8; 32], &[0x02u8; 32])
            .with_kid("assert-key-01".into());
        assert_eq!(key.kid(), Some("assert-key-01"));
    }

    #[test]
    fn p256_verifying_key_try_from_ec_key_roundtrip() {
        use p256::ecdsa::{SigningKey, VerifyingKey};
        let mut rng_seed = [0u8; 32];
        for (i, b) in rng_seed.iter_mut().enumerate() {
            *b = i as u8;
        }
        let signing = SigningKey::from_bytes(&rng_seed.into()).unwrap();
        let verifying = signing.verifying_key();
        let point = verifying.to_sec1_point(false);
        let x_bytes = point.x().unwrap();
        let y_bytes = point.y().unwrap();
        let key = EcKey::from_p256_coordinates(x_bytes.as_ref(), y_bytes.as_ref());

        let recovered = VerifyingKey::try_from(&key).unwrap();
        assert_eq!(&recovered, verifying);
    }

    #[test]
    fn p256_verifying_key_try_from_ec_key_rejects_wrong_curve() {
        let key = EcKey::new("P-384".into(), "x".into(), "y".into());
        let err = EcdsaVerifyingKey::try_from(&key).unwrap_err();
        assert!(matches!(err, EcKeyError::UnsupportedCurve(c) if c == "P-384"));
    }

    #[test]
    fn p256_verifying_key_try_from_ec_key_rejects_invalid_base64() {
        let key = EcKey::new("P-256".into(), "!!!not-base64".into(), "y".into());
        let err = EcdsaVerifyingKey::try_from(&key).unwrap_err();
        assert!(matches!(
            err,
            EcKeyError::InvalidCoordinate { component: "x", .. }
        ));
    }

    #[test]
    fn multibase_unsupported_prefix() {
        assert!(matches!(
            PublicKeyMultibase::from_str("mSomeBase64"),
            Err(DIDDocError::Multibase(MultibaseError::UnsupportedPrefix(
                'm'
            )))
        ));
    }

    #[test]
    fn jwk_okp_roundtrip() {
        let v = json!({ "kty": "OKP", "crv": "Ed25519", "x": "abc123" });
        let jwk = PublicKeyJwk::try_from(&v).unwrap();
        assert_eq!(jwk.kty(), "OKP");
        assert_eq!(jwk.crv(), Some("Ed25519"));
        assert_eq!(jwk.x(), Some("abc123"));
        assert_eq!(jwk.y(), None);
        assert_eq!(jwk.n(), None);
        assert_eq!(Value::from(jwk), v);
    }

    #[test]
    fn jwk_ec_roundtrip() {
        let v = json!({ "kty": "EC", "crv": "P-256", "x": "xval", "y": "yval" });
        let jwk = PublicKeyJwk::try_from(&v).unwrap();
        assert_eq!(jwk.kty(), "EC");
        assert_eq!(jwk.crv(), Some("P-256"));
        assert_eq!(jwk.x(), Some("xval"));
        assert_eq!(jwk.y(), Some("yval"));
        assert_eq!(jwk.n(), None);
        assert_eq!(Value::from(jwk), v);
    }

    #[test]
    fn jwk_rsa_roundtrip() {
        let v = json!({ "kty": "RSA", "n": "modulus", "e": "AQAB" });
        let jwk = PublicKeyJwk::try_from(&v).unwrap();
        assert_eq!(jwk.kty(), "RSA");
        assert_eq!(jwk.n(), Some("modulus"));
        assert_eq!(jwk.e(), Some("AQAB"));
        assert_eq!(jwk.crv(), None);
        assert_eq!(Value::from(jwk), v);
    }

    #[test]
    fn jwk_unknown_kty() {
        let v = json!({ "kty": "oct", "k": "secret" });
        assert!(matches!(
            PublicKeyJwk::try_from(&v).unwrap_err(),
            DIDDocError::InvalidFormat(_)
        ));
    }

    #[test]
    fn ec_key_direct_access() {
        let v = json!({ "kty": "EC", "crv": "P-256", "x": "xval", "y": "yval" });
        let PublicKeyJwk::Ec(key) = PublicKeyJwk::try_from(&v).unwrap() else {
            panic!("expected EC");
        };
        assert_eq!(key.crv(), "P-256");
        assert_eq!(key.x(), "xval");
        assert_eq!(key.y(), "yval");
    }

    #[test]
    fn okp_key_direct_access() {
        let v = json!({ "kty": "OKP", "crv": "Ed25519", "x": "abc123" });
        let PublicKeyJwk::Okp(key) = PublicKeyJwk::try_from(&v).unwrap() else {
            panic!("expected OKP");
        };
        assert_eq!(key.crv(), "Ed25519");
        assert_eq!(key.x(), "abc123");
    }

    #[test]
    fn rsa_key_direct_access() {
        let v = json!({ "kty": "RSA", "n": "modulus", "e": "AQAB" });
        let PublicKeyJwk::Rsa(key) = PublicKeyJwk::try_from(&v).unwrap() else {
            panic!("expected RSA");
        };
        assert_eq!(key.n(), "modulus");
        assert_eq!(key.e(), "AQAB");
    }

    #[test]
    fn jwk_optional_fields_round_trip_for_every_key_type() {
        let keys = [
            json!({ "kty": "EC", "crv": "P-256", "x": "eA", "y": "eQ" }),
            json!({ "kty": "OKP", "crv": "Ed25519", "x": "eA" }),
            json!({ "kty": "RSA", "n": "bg", "e": "AQAB" }),
        ];
        for mut key in keys {
            key["use"] = json!("enc");
            key["key_ops"] = json!(["encrypt", "wrapKey"]);
            key["alg"] = json!("some-alg");
            key["kid"] = json!("key-01");

            let jwk = PublicKeyJwk::try_from(&key).unwrap();

            assert_eq!(jwk.use_(), Some(KeyUse::Enc));
            assert_eq!(
                jwk.key_ops(),
                Some(["encrypt".to_string(), "wrapKey".to_string()].as_slice())
            );
            assert_eq!(jwk.alg(), Some("some-alg"));
            assert_eq!(jwk.kid(), Some("key-01"));
            assert_eq!(Value::from(jwk), key);
        }
    }

    #[test]
    fn jwk_with_an_invalid_use_is_rejected() {
        let mut key = json!({ "kty": "OKP", "crv": "Ed25519", "x": "eA", "use": "sign" });
        assert!(matches!(
            PublicKeyJwk::try_from(&key),
            Err(DIDDocError::InvalidFormat(_))
        ));

        key["use"] = json!(1);
        assert!(matches!(
            PublicKeyJwk::try_from(&key),
            Err(DIDDocError::InvalidFieldType(_))
        ));
    }
}
