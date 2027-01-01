//! Status lists: whether a credential or a trust statement has been revoked or suspended.
//!
//! SWIYU uses the `SwissTokenStatusList-1.0`, which is based on the [Token Status
//! List](https://datatracker.ietf.org/doc/draft-ietf-oauth-status-list/) of the IETF.
//!
//! - A credential or statement contains a [`StatusListPointer`]: the URL of a list and the index of
//!   its slot in it.
//! - The list is published as a signed JWT. [`StatusListJwtHeader`] and [`StatusListJwtPayload`]
//!   are its two parts.
//! - [`StatusList`] is the list itself. [`StatusList::value_at`] reads a slot as [`StatusValue`].
//!
//! The caller fetches the JWT and verifies its signature, its issuer and its expiry before using
//! the list.
//!
//! # Examples
//!
//! ```
//! # use std::error::Error;
//! #
//! # fn main() -> Result<(), Box<dyn Error>> {
//! use serde_json::{Value, json};
//! use swiyu_core::statuslist::{
//!     SWIYU_STATUS_LIST_BITS, StatusList, StatusListPointer, StatusValue,
//! };
//!
//! // The issuer revokes the credential in slot 3 and publishes the list.
//! let mut list = StatusList::new(SWIYU_STATUS_LIST_BITS, 1024)?;
//! list.set_at(3, StatusValue::Revoked)?;
//! let published = Value::from(&list);
//!
//! // The verifier looks up the slot the credential points to.
//! let pointer = StatusListPointer::try_from(&json!({
//!     "idx": 3,
//!     "uri": "https://status.example.com/list.jwt",
//! }))?;
//! let list = StatusList::try_from(&published)?;
//! let status = list.value_at(pointer.idx())?;
//! assert_eq!(status, StatusValue::Revoked);
//! assert!(!status.is_valid());
//! #
//! #     Ok(())
//! # }
//! ```

use std::io::{self, Read, Write};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use serde_json::{Value, json};

// SWIYU-profile parameters: the values producer (issuer) and consumer
// (verifier) must agree on. Centralised here so the agreement is structural
// rather than coincidental.

/// Type tag carried in the SD-JWT VC's `status.status_list.type` field. Names
/// the SWIYU profile so verifiers know how to interpret the bitstring.
pub const SWIYU_STATUS_LIST_TYPE: &str = "SwissTokenStatusList-1.0";

/// Slot width SWIYU uses for its combined revocation+suspension list.
pub const SWIYU_STATUS_LIST_BITS: u8 = 2;

/// Number of slots per SWIYU status list. At [`SWIYU_STATUS_LIST_BITS`] the
/// bitstring is 32_768 bytes long.
pub const SWIYU_STATUS_LIST_CAPACITY: u64 = 131_072;

/// JOSE `typ` value for the wallet-facing status-list JWT, content-typed
/// `application/statuslist+jwt`.
pub const STATUSLIST_JWT_TYP: &str = "statuslist+jwt";

/// Largest decompressed bitstring that is accepted, in bytes: 67 million slots
/// at [`SWIYU_STATUS_LIST_BITS`]. zlib compresses up to 1000-fold, so without a
/// limit a small status-list JWT could fill the memory.
pub const MAX_BITSTRING_BYTES: usize = 16 * 1024 * 1024;

/// The reason why a status list, or an object that refers to one, cannot be read or written.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StatusListError {
    /// A required field is missing from the payload.
    #[error("missing '{0}' in status_list")]
    MissingField(&'static str),
    /// A field has the wrong JSON type.
    #[error("field '{0}' has the wrong type in status_list")]
    InvalidFieldType(&'static str),
    /// `bits` is something other than `1` or `2`.
    #[error("unsupported 'bits' value {0} (expected 1 or 2)")]
    UnsupportedBits(u8),
    /// `lst` is not valid base64url.
    #[error("'lst' is not valid base64url")]
    InvalidBase64,
    /// zlib decompression of `lst` failed.
    #[error("decompressing 'lst' failed: {0}")]
    Decompress(#[source] io::Error),
    /// The decompressed `lst` is longer than [`MAX_BITSTRING_BYTES`].
    #[error("decompressed 'lst' exceeds {MAX_BITSTRING_BYTES} bytes")]
    BitstringTooLarge,
    /// Slot index lies past the end of the bitstring.
    #[error("idx {idx} exceeds bitstring length ({slots} slots)")]
    IdxOutOfRange {
        /// The requested index.
        idx: u64,
        /// The number of slots.
        slots: u64,
    },
    /// `capacity * bits` is not a multiple of 8 (would leave a
    /// trailing partial byte).
    #[error("capacity {capacity} at bits={bits} does not align to whole bytes")]
    InvalidCapacity {
        /// The requested number of slots.
        capacity: u64,
        /// The width of a slot in bits.
        bits: u8,
    },
    /// A `StatusValue` does not fit in the list's `bits` width
    /// (e.g. `Suspended` or `Reserved(2..)` written to a 1-bit list).
    #[error("value {raw} does not fit in bits={bits}")]
    ValueOutOfRange {
        /// The number that stands for the value.
        raw: u8,
        /// The width of a slot in bits.
        bits: u8,
    },
}

/// Pointer at `payload.status.status_list` of an SD-JWT VC, identifying the
/// status list to consult and the slot within it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusListPointer {
    // Issuer-supplied type tag, e.g. `"SwissTokenStatusList-1.0"`. Stored
    // verbatim; not interpreted by this crate (slot-width interpretation comes
    // from the fetched list's `bits` field, not this tag). `None` when absent:
    // the Token Status List draft defines only `idx` and `uri`, and Trust
    // Protocol 2.0 trust statements omit the tag.
    type_: Option<String>,
    // 0-based index of this credential's slot in the bitstring.
    idx: u64,
    uri: String,
}

impl StatusListPointer {
    /// Creates a pointer to slot `idx` of the list at `uri`. `type_` is usually
    /// [`SWIYU_STATUS_LIST_TYPE`].
    pub fn new(type_: String, idx: u64, uri: String) -> Self {
        Self {
            type_: Some(type_),
            idx,
            uri,
        }
    }

    /// The type of the list, e.g. [`SWIYU_STATUS_LIST_TYPE`]. Trust statements leave it out.
    pub fn type_(&self) -> Option<&str> {
        self.type_.as_deref()
    }

    /// The index of the slot, starting at 0.
    pub fn idx(&self) -> u64 {
        self.idx
    }

    /// The URL of the status-list JWT.
    pub fn uri(&self) -> &str {
        &self.uri
    }
}

/// Parses the `status_list` object embedded inside an SD-JWT VC's
/// `payload.status` claim. Requires `idx` and `uri`; `type` is optional.
///
/// # Errors
///
/// Returns [`StatusListError::MissingField`] or [`StatusListError::InvalidFieldType`].
impl TryFrom<&Value> for StatusListPointer {
    type Error = StatusListError;

    fn try_from(v: &Value) -> Result<Self, Self::Error> {
        let obj = v
            .as_object()
            .ok_or(StatusListError::InvalidFieldType("status_list"))?;
        let type_ = match obj.get("type") {
            None => None,
            Some(value) => Some(
                value
                    .as_str()
                    .ok_or(StatusListError::InvalidFieldType("type"))?
                    .to_string(),
            ),
        };
        let idx = obj
            .get("idx")
            .ok_or(StatusListError::MissingField("idx"))?
            .as_u64()
            .ok_or(StatusListError::InvalidFieldType("idx"))?;
        let uri = obj
            .get("uri")
            .ok_or(StatusListError::MissingField("uri"))?
            .as_str()
            .ok_or(StatusListError::InvalidFieldType("uri"))?
            .to_string();
        Ok(Self { type_, idx, uri })
    }
}

/// Emits the `status_list` object an SD-JWT VC issuer embeds at
/// `payload.status.status_list`. Inverse of `TryFrom<&Value>`.
impl From<&StatusListPointer> for Value {
    fn from(pointer: &StatusListPointer) -> Self {
        let mut value = json!({
            "idx": pointer.idx,
            "uri": pointer.uri,
        });
        if let Some(type_) = &pointer.type_ {
            value["type"] = json!(type_);
        }
        value
    }
}

/// Semantic interpretation of a status-list slot value.
///
/// For 2-bit lists (the SWIYU default) the four codepoints are `Valid` (0),
/// `Revoked` (1), `Suspended` (2), and `Reserved` (3). For 1-bit lists only
/// `Valid` (0) and `Revoked` (1) appear.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusValue {
    /// Neither revoked nor suspended (0).
    Valid,
    /// Revoked for good (1).
    Revoked,
    /// Not valid for now (2).
    Suspended,
    /// Any non-{0,1,2} value. Carries the raw bit pattern for diagnostics.
    Reserved(u8),
}

impl StatusValue {
    /// Translates the raw bit-pattern into the semantic enum. Width must be the
    /// list's `bits` value so that 1-bit lists never produce `Suspended`.
    fn from_raw(raw: u8, bits: u8) -> Self {
        match (bits, raw) {
            (_, 0) => Self::Valid,
            (_, 1) => Self::Revoked,
            (2, 2) => Self::Suspended,
            _ => Self::Reserved(raw),
        }
    }

    /// Returns true iff the credential is currently considered valid by the
    /// issuer of the status list.
    pub fn is_valid(&self) -> bool {
        matches!(self, Self::Valid)
    }

    /// Inverse of [`Self::from_raw`]: encodes the semantic value as the
    /// raw bit pattern for a list of width `bits`. Errors if the value
    /// does not fit (e.g. `Suspended` on a 1-bit list).
    fn to_raw(self, bits: u8) -> Result<u8, StatusListError> {
        let raw = u8::from(self);
        let max = match bits {
            1 => 1u8,
            2 => 0b11,
            other => return Err(StatusListError::UnsupportedBits(other)),
        };
        if raw > max {
            return Err(StatusListError::ValueOutOfRange { raw, bits });
        }
        Ok(raw)
    }
}

/// Width-agnostic numeric encoding: `Valid` → 0, `Revoked` → 1,
/// `Suspended` → 2, `Reserved(n)` → `n`. The width-aware variant
/// (which fails when a value doesn't fit) lives on `StatusList::set_at`.
impl From<StatusValue> for u8 {
    fn from(value: StatusValue) -> Self {
        match value {
            StatusValue::Valid => 0,
            StatusValue::Revoked => 1,
            StatusValue::Suspended => 2,
            StatusValue::Reserved(n) => n,
        }
    }
}

/// Width-agnostic decoding: 0/1/2 map to the named variants, anything
/// else falls into `Reserved`. For width-aware decoding (which never
/// returns `Suspended` for a 1-bit list), use [`StatusList::value_at`].
impl From<u8> for StatusValue {
    fn from(raw: u8) -> Self {
        match raw {
            0 => Self::Valid,
            1 => Self::Revoked,
            2 => Self::Suspended,
            other => Self::Reserved(other),
        }
    }
}

/// A decoded status list: the decompressed bitstring plus the slot width.
///
/// Constructed from a status-list JWT's `payload.status_list` object
/// via `TryFrom<&Value>`. Read individual slots with
/// [`StatusList::value_at`]; serialise back to a JSON value via
/// `From<&StatusList>` (produces the inner object the caller embeds
/// at `status_list`).
#[derive(Debug, Clone)]
pub struct StatusList {
    bits: u8,
    bytes: Vec<u8>,
}

// The IETF draft reserves the other widths.
fn check_bits(bits: u8) -> Result<(), StatusListError> {
    if bits == 1 || bits == 2 {
        Ok(())
    } else {
        Err(StatusListError::UnsupportedBits(bits))
    }
}

impl StatusList {
    /// Creates a list of `capacity` slots of `bits` bits, all [`Valid`][StatusValue::Valid].
    ///
    /// SWIYU uses [`SWIYU_STATUS_LIST_BITS`] and [`SWIYU_STATUS_LIST_CAPACITY`].
    ///
    /// # Errors
    ///
    /// Returns [`StatusListError::UnsupportedBits`] if `bits` is not 1 or 2, and
    /// [`StatusListError::InvalidCapacity`] if the slots do not fill whole bytes.
    pub fn new(bits: u8, capacity: u64) -> Result<Self, StatusListError> {
        check_bits(bits)?;
        let total_bits = capacity
            .checked_mul(bits as u64)
            .ok_or(StatusListError::InvalidCapacity { capacity, bits })?;
        if total_bits % 8 != 0 {
            return Err(StatusListError::InvalidCapacity { capacity, bits });
        }
        let bytes_len = (total_bits / 8) as usize;
        Ok(Self {
            bits,
            bytes: vec![0u8; bytes_len],
        })
    }

    /// Creates a list from its decompressed bitstring, e.g. one saved with
    /// [`as_bytes`][Self::as_bytes].
    ///
    /// # Errors
    ///
    /// Returns [`StatusListError::UnsupportedBits`] if `bits` is not 1 or 2.
    pub fn from_raw(bits: u8, bytes: Vec<u8>) -> Result<Self, StatusListError> {
        check_bits(bits)?;
        Ok(Self { bits, bytes })
    }

    /// The width of a slot in bits: 1 or 2.
    pub fn bits(&self) -> u8 {
        self.bits
    }

    /// The decompressed bitstring, e.g. to save the list. See [`from_raw`][Self::from_raw].
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Total number of slots the bitstring can represent. For a 2-bit list of
    /// 25,000 bytes this returns 100,000.
    pub fn len(&self) -> u64 {
        let slots_per_byte = (8 / self.bits) as u64;
        self.bytes.len() as u64 * slots_per_byte
    }

    /// Whether the list has no slots.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Reads the slot at `idx`.
    ///
    /// # Errors
    ///
    /// Returns [`StatusListError::IdxOutOfRange`] if the list has no such slot. Do not treat the
    /// credential as valid in this case.
    pub fn value_at(&self, idx: u64) -> Result<StatusValue, StatusListError> {
        let raw = match self.bits {
            1 => {
                let byte_idx = (idx / 8) as usize;
                let bit_idx = (idx % 8) as u8;
                let byte = self
                    .bytes
                    .get(byte_idx)
                    .ok_or(StatusListError::IdxOutOfRange {
                        idx,
                        slots: self.len(),
                    })?;
                (byte >> bit_idx) & 1
            }
            2 => {
                let byte_idx = (idx / 4) as usize;
                let shift = ((idx % 4) * 2) as u8;
                let byte = self
                    .bytes
                    .get(byte_idx)
                    .ok_or(StatusListError::IdxOutOfRange {
                        idx,
                        slots: self.len(),
                    })?;
                (byte >> shift) & 0b11
            }
            other => return Err(StatusListError::UnsupportedBits(other)),
        };
        Ok(StatusValue::from_raw(raw, self.bits))
    }

    /// Writes the slot at `idx`.
    ///
    /// # Errors
    ///
    /// Returns [`StatusListError::IdxOutOfRange`] if the list has no such slot, and
    /// [`StatusListError::ValueOutOfRange`] if `value` does not fit in it, e.g.
    /// [`Suspended`][StatusValue::Suspended] in a 1-bit list.
    pub fn set_at(&mut self, idx: u64, value: StatusValue) -> Result<(), StatusListError> {
        let raw = value.to_raw(self.bits)?;
        let slots = self.len();
        match self.bits {
            1 => {
                let byte_idx = (idx / 8) as usize;
                let bit = (idx % 8) as u8;
                let byte = self
                    .bytes
                    .get_mut(byte_idx)
                    .ok_or(StatusListError::IdxOutOfRange { idx, slots })?;
                *byte = (*byte & !(1 << bit)) | ((raw & 1) << bit);
            }
            2 => {
                let byte_idx = (idx / 4) as usize;
                let shift = ((idx % 4) * 2) as u8;
                let byte = self
                    .bytes
                    .get_mut(byte_idx)
                    .ok_or(StatusListError::IdxOutOfRange { idx, slots })?;
                *byte = (*byte & !(0b11 << shift)) | ((raw & 0b11) << shift);
            }
            other => return Err(StatusListError::UnsupportedBits(other)),
        }
        Ok(())
    }
}

/// Reads the `status_list` object of the payload of a status-list JWT. `bits` is 1 if it is
/// missing.
///
/// # Errors
///
/// Returns a [`StatusListError`] if a field is missing or not valid, or if the decompressed list is
/// longer than [`MAX_BITSTRING_BYTES`].
impl TryFrom<&Value> for StatusList {
    type Error = StatusListError;

    fn try_from(value: &Value) -> Result<Self, Self::Error> {
        let obj = value
            .as_object()
            .ok_or(StatusListError::InvalidFieldType("status_list"))?;
        let bits = obj.get("bits").map_or(Ok(1u8), |v| {
            v.as_u64()
                .and_then(|n| u8::try_from(n).ok())
                .ok_or(StatusListError::InvalidFieldType("bits"))
        })?;
        check_bits(bits)?;
        let lst = obj
            .get("lst")
            .ok_or(StatusListError::MissingField("lst"))?
            .as_str()
            .ok_or(StatusListError::InvalidFieldType("lst"))?;
        let compressed = URL_SAFE_NO_PAD
            .decode(lst)
            .map_err(|_| StatusListError::InvalidBase64)?;
        let mut bytes = Vec::new();
        ZlibDecoder::new(&compressed[..])
            .take(MAX_BITSTRING_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(StatusListError::Decompress)?;
        if bytes.len() > MAX_BITSTRING_BYTES {
            return Err(StatusListError::BitstringTooLarge);
        }
        Ok(Self { bits, bytes })
    }
}

/// Encodes this list as the inner `status_list` JSON object: zlib-
/// compresses the bitstring (default level), base64url-encodes
/// (`URL_SAFE_NO_PAD`) the result, and emits `{ "bits": …, "lst": … }`.
/// Caller wraps with `{ "status_list": <value> }` when they want the
/// outer envelope. Round-trips exactly through `TryFrom<&Value>`, unless the
/// bitstring exceeds [`MAX_BITSTRING_BYTES`].
impl From<&StatusList> for Value {
    fn from(list: &StatusList) -> Self {
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder
            .write_all(&list.bytes)
            .expect("ZlibEncoder over Vec is infallible");
        let compressed = encoder
            .finish()
            .expect("ZlibEncoder finish over Vec is infallible");
        let lst = URL_SAFE_NO_PAD.encode(compressed);
        json!({
            "bits": list.bits,
            "lst": lst,
        })
    }
}

/// The JOSE header of a status-list JWT.
///
/// Convert it from and to JSON with [`TryFrom<&Value>`][TryFrom] and [`From`]. The values are not
/// checked: compare `typ` with [`STATUSLIST_JWT_TYP`], and `kid` with the expected issuer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusListJwtHeader {
    alg: String,
    typ: String,
    kid: String,
}

impl StatusListJwtHeader {
    /// Creates a header. `typ` is usually [`STATUSLIST_JWT_TYP`].
    pub fn new(alg: String, typ: String, kid: String) -> Self {
        Self { alg, typ, kid }
    }

    /// The signature algorithm, e.g. `ES256`.
    pub fn alg(&self) -> &str {
        &self.alg
    }

    /// The type of the token.
    pub fn typ(&self) -> &str {
        &self.typ
    }

    /// The id of the key that signed the token.
    pub fn kid(&self) -> &str {
        &self.kid
    }
}

impl TryFrom<&Value> for StatusListJwtHeader {
    type Error = StatusListError;

    fn try_from(v: &Value) -> Result<Self, Self::Error> {
        let obj = v
            .as_object()
            .ok_or(StatusListError::InvalidFieldType("header"))?;
        let alg = obj
            .get("alg")
            .ok_or(StatusListError::MissingField("alg"))?
            .as_str()
            .ok_or(StatusListError::InvalidFieldType("alg"))?
            .to_string();
        let typ = obj
            .get("typ")
            .ok_or(StatusListError::MissingField("typ"))?
            .as_str()
            .ok_or(StatusListError::InvalidFieldType("typ"))?
            .to_string();
        let kid = obj
            .get("kid")
            .ok_or(StatusListError::MissingField("kid"))?
            .as_str()
            .ok_or(StatusListError::InvalidFieldType("kid"))?
            .to_string();
        Ok(Self { alg, typ, kid })
    }
}

impl From<&StatusListJwtHeader> for Value {
    fn from(header: &StatusListJwtHeader) -> Self {
        json!({
            "alg": header.alg,
            "typ": header.typ,
            "kid": header.kid,
        })
    }
}

/// The payload of a status-list JWT.
///
/// Convert it from and to JSON with [`TryFrom<&Value>`][TryFrom] and [`From`]. Whether the list has
/// expired is for the caller to check.
///
/// ```
/// # use std::error::Error;
/// #
/// # fn main() -> Result<(), Box<dyn Error>> {
/// use serde_json::Value;
/// use swiyu_core::statuslist::{StatusList, StatusListJwtPayload};
///
/// let payload = StatusListJwtPayload::new(
///     "did:webvh:QmeRNdoyWo1JGLpEMBBog8w6ge9DwhifotUfyP9vGG2mV9:example.com".into(),
///     "https://status.example.com/list.jwt".into(),
///     1_767_225_600,
///     None,
///     StatusList::new(2, 1024)?,
/// );
/// let claims = Value::from(&payload);
/// let received = StatusListJwtPayload::try_from(&claims)?;
/// assert_eq!(received.list().len(), 1024);
/// #
/// #     Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct StatusListJwtPayload {
    iss: String,
    sub: String,
    iat: u64,
    exp: Option<u64>,
    list: StatusList,
}

impl StatusListJwtPayload {
    /// Creates a payload from its claims, see the getters of the same names.
    pub fn new(iss: String, sub: String, iat: u64, exp: Option<u64>, list: StatusList) -> Self {
        Self {
            iss,
            sub,
            iat,
            exp,
            list,
        }
    }

    /// The DID of the issuer.
    pub fn iss(&self) -> &str {
        &self.iss
    }

    /// The URL the JWT is published at.
    pub fn sub(&self) -> &str {
        &self.sub
    }

    /// When the JWT was issued, in Unix seconds.
    pub fn iat(&self) -> u64 {
        self.iat
    }

    /// When the JWT expires, in Unix seconds.
    pub fn exp(&self) -> Option<u64> {
        self.exp
    }

    /// The status list.
    pub fn list(&self) -> &StatusList {
        &self.list
    }

    /// Consumes the payload and returns the status list.
    pub fn into_list(self) -> StatusList {
        self.list
    }
}

impl TryFrom<&Value> for StatusListJwtPayload {
    type Error = StatusListError;

    fn try_from(v: &Value) -> Result<Self, Self::Error> {
        let obj = v
            .as_object()
            .ok_or(StatusListError::InvalidFieldType("payload"))?;
        let iss = obj
            .get("iss")
            .ok_or(StatusListError::MissingField("iss"))?
            .as_str()
            .ok_or(StatusListError::InvalidFieldType("iss"))?
            .to_string();
        let sub = obj
            .get("sub")
            .ok_or(StatusListError::MissingField("sub"))?
            .as_str()
            .ok_or(StatusListError::InvalidFieldType("sub"))?
            .to_string();
        let iat = obj
            .get("iat")
            .ok_or(StatusListError::MissingField("iat"))?
            .as_u64()
            .ok_or(StatusListError::InvalidFieldType("iat"))?;
        let exp = match obj.get("exp") {
            None => None,
            Some(Value::Null) => None,
            Some(v) => Some(v.as_u64().ok_or(StatusListError::InvalidFieldType("exp"))?),
        };
        let inner = obj
            .get("status_list")
            .ok_or(StatusListError::MissingField("status_list"))?;
        let list = StatusList::try_from(inner)?;
        Ok(Self {
            iss,
            sub,
            iat,
            exp,
            list,
        })
    }
}

impl From<&StatusListJwtPayload> for Value {
    fn from(payload: &StatusListJwtPayload) -> Self {
        let mut obj = serde_json::Map::new();
        obj.insert("iss".into(), Value::String(payload.iss.clone()));
        obj.insert("sub".into(), Value::String(payload.sub.clone()));
        obj.insert("iat".into(), Value::Number(payload.iat.into()));
        if let Some(exp) = payload.exp {
            obj.insert("exp".into(), Value::Number(exp.into()));
        }
        obj.insert("status_list".into(), Value::from(&payload.list));
        Value::Object(obj)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::ZlibEncoder;
    use serde_json::json;
    use std::io::Write;

    fn encode_lst(bytes: &[u8]) -> String {
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(bytes).unwrap();
        let compressed = enc.finish().unwrap();
        URL_SAFE_NO_PAD.encode(compressed)
    }

    fn inner_with(bits: Option<u8>, bytes: &[u8]) -> Value {
        let mut sl = serde_json::Map::new();
        if let Some(b) = bits {
            sl.insert("bits".into(), json!(b));
        }
        sl.insert("lst".into(), json!(encode_lst(bytes)));
        Value::Object(sl)
    }

    #[test]
    fn try_from_two_bit() {
        // 0x55 = 0b01_01_01_01 → slots 0..3 read as 1 (revoked).
        let inner = inner_with(Some(2), &[0x55]);
        let list = StatusList::try_from(&inner).unwrap();
        assert_eq!(list.bits(), 2);
        assert_eq!(list.len(), 4);
        assert_eq!(list.value_at(0).unwrap(), StatusValue::Revoked);
        assert_eq!(list.value_at(3).unwrap(), StatusValue::Revoked);
    }

    #[test]
    fn try_from_one_bit_default() {
        // No 'bits' field → defaults to 1.
        let inner = inner_with(None, &[0b00010000]);
        let list = StatusList::try_from(&inner).unwrap();
        assert_eq!(list.bits(), 1);
        assert_eq!(list.value_at(0).unwrap(), StatusValue::Valid);
        assert_eq!(list.value_at(4).unwrap(), StatusValue::Revoked);
    }

    #[test]
    fn value_at_two_bit_codepoints() {
        // 0b11_10_01_00 → slots: 0=Valid, 1=Revoked, 2=Suspended, 3=Reserved(3)
        let inner = inner_with(Some(2), &[0b11_10_01_00]);
        let list = StatusList::try_from(&inner).unwrap();
        assert_eq!(list.value_at(0).unwrap(), StatusValue::Valid);
        assert_eq!(list.value_at(1).unwrap(), StatusValue::Revoked);
        assert_eq!(list.value_at(2).unwrap(), StatusValue::Suspended);
        assert_eq!(list.value_at(3).unwrap(), StatusValue::Reserved(3));
    }

    #[test]
    fn value_at_idx_out_of_range() {
        let inner = inner_with(Some(2), &[0x00]);
        let list = StatusList::try_from(&inner).unwrap();
        let err = list.value_at(10).unwrap_err();
        assert!(matches!(
            err,
            StatusListError::IdxOutOfRange { idx: 10, slots: 4 }
        ));
    }

    #[test]
    fn unsupported_bits_rejected() {
        let inner = inner_with(Some(4), &[0]);
        assert!(matches!(
            StatusList::try_from(&inner).unwrap_err(),
            StatusListError::UnsupportedBits(4)
        ));
    }

    #[test]
    fn try_from_rejects_non_object() {
        assert!(matches!(
            StatusList::try_from(&json!("not an object")).unwrap_err(),
            StatusListError::InvalidFieldType("status_list")
        ));
    }

    #[test]
    fn missing_lst() {
        let inner = json!({ "bits": 2 });
        assert!(matches!(
            StatusList::try_from(&inner).unwrap_err(),
            StatusListError::MissingField("lst")
        ));
    }

    #[test]
    fn invalid_base64_lst() {
        let inner = json!({ "bits": 2, "lst": "!!!not-base64!!!" });
        assert!(matches!(
            StatusList::try_from(&inner).unwrap_err(),
            StatusListError::InvalidBase64
        ));
    }

    #[test]
    fn invalid_zlib_data() {
        // Valid base64url but the bytes aren't a zlib stream.
        let bad = URL_SAFE_NO_PAD.encode(b"not-zlib-data");
        let inner = json!({ "bits": 2, "lst": bad });
        assert!(matches!(
            StatusList::try_from(&inner).unwrap_err(),
            StatusListError::Decompress(_)
        ));
    }

    #[test]
    fn bitstring_over_the_limit_is_rejected() {
        let largest = inner_with(Some(2), &vec![0; MAX_BITSTRING_BYTES]);
        assert_eq!(
            StatusList::try_from(&largest).unwrap().as_bytes().len(),
            MAX_BITSTRING_BYTES
        );
        let too_large = inner_with(Some(2), &vec![0; MAX_BITSTRING_BYTES + 1]);
        assert!(matches!(
            StatusList::try_from(&too_large).unwrap_err(),
            StatusListError::BitstringTooLarge
        ));
    }

    #[test]
    fn pointer_round_trip() {
        let v = json!({
            "type": "SwissTokenStatusList-1.0",
            "idx": 643u64,
            "uri": "https://status-reg.example.com/list.jwt",
        });
        let p = StatusListPointer::try_from(&v).unwrap();
        assert_eq!(p.type_(), Some("SwissTokenStatusList-1.0"));
        assert_eq!(p.idx(), 643);
        assert_eq!(p.uri(), "https://status-reg.example.com/list.jwt");
    }

    #[test]
    fn pointer_without_type_is_accepted() {
        let v = json!({ "idx": 23u64, "uri": "https://status-reg.example.com/list.jwt" });
        let p = StatusListPointer::try_from(&v).unwrap();
        assert_eq!(p.type_(), None);
        assert_eq!(p.idx(), 23);
        assert_eq!(Value::from(&p), v);
    }

    #[test]
    fn pointer_type_wrong_type() {
        let v = json!({ "type": 1, "idx": 23u64, "uri": "y" });
        assert!(matches!(
            StatusListPointer::try_from(&v).unwrap_err(),
            StatusListError::InvalidFieldType("type")
        ));
    }

    #[test]
    fn pointer_missing_idx() {
        let v = json!({ "type": "x", "uri": "y" });
        assert!(matches!(
            StatusListPointer::try_from(&v).unwrap_err(),
            StatusListError::MissingField("idx")
        ));
    }

    #[test]
    fn pointer_idx_wrong_type() {
        let v = json!({ "type": "x", "idx": "643", "uri": "y" });
        assert!(matches!(
            StatusListPointer::try_from(&v).unwrap_err(),
            StatusListError::InvalidFieldType("idx")
        ));
    }

    #[test]
    fn status_value_is_valid() {
        assert!(StatusValue::Valid.is_valid());
        assert!(!StatusValue::Revoked.is_valid());
        assert!(!StatusValue::Suspended.is_valid());
        assert!(!StatusValue::Reserved(3).is_valid());
    }

    #[test]
    fn len_for_two_bit_list() {
        let inner = inner_with(Some(2), &vec![0u8; 25_000]);
        let list = StatusList::try_from(&inner).unwrap();
        assert_eq!(list.len(), 100_000);
    }

    #[test]
    fn new_creates_zero_bitstring_of_correct_length() {
        let list = StatusList::new(2, 131_072).unwrap();
        assert_eq!(list.bits(), 2);
        assert_eq!(list.len(), 131_072);
        assert_eq!(list.bytes.len(), 32_768);
        assert!(list.bytes.iter().all(|b| *b == 0));
    }

    #[test]
    fn new_one_bit_capacity_aligns_to_byte_boundary() {
        let list = StatusList::new(1, 64).unwrap();
        assert_eq!(list.bytes.len(), 8);
        assert_eq!(list.len(), 64);
    }

    #[test]
    fn new_rejects_unsupported_bits() {
        assert!(matches!(
            StatusList::new(4, 32).unwrap_err(),
            StatusListError::UnsupportedBits(4)
        ));
    }

    #[test]
    fn new_rejects_misaligned_capacity() {
        assert!(matches!(
            StatusList::new(1, 5).unwrap_err(),
            StatusListError::InvalidCapacity {
                capacity: 5,
                bits: 1,
            }
        ));
        assert!(matches!(
            StatusList::new(2, 3).unwrap_err(),
            StatusListError::InvalidCapacity {
                capacity: 3,
                bits: 2,
            }
        ));
    }

    #[test]
    fn set_at_two_bit_lays_out_lsb_first() {
        // Layout (LSB-first):
        //   byte = | idx 3 (bits 7..6) | idx 2 (5..4) | idx 1 (3..2) | idx 0 (1..0) |
        // idx 0 = Revoked (01), idx 1 = Suspended (10),
        // idx 2 = Revoked (01), idx 3 = Suspended (10).
        // → 0b10_01_10_01 = 0x99
        let mut list = StatusList::new(2, 4).unwrap();
        list.set_at(0, StatusValue::Revoked).unwrap();
        list.set_at(1, StatusValue::Suspended).unwrap();
        list.set_at(2, StatusValue::Revoked).unwrap();
        list.set_at(3, StatusValue::Suspended).unwrap();
        assert_eq!(list.bytes[0], 0b10_01_10_01);
    }

    #[test]
    fn set_at_one_bit_writes_only_the_named_bit() {
        let mut list = StatusList::new(1, 16).unwrap();
        list.set_at(0, StatusValue::Revoked).unwrap();
        list.set_at(7, StatusValue::Revoked).unwrap();
        list.set_at(8, StatusValue::Revoked).unwrap();
        // bits 0 and 7 of byte 0; bit 0 of byte 1.
        assert_eq!(list.bytes[0], 0b1000_0001);
        assert_eq!(list.bytes[1], 0b0000_0001);
    }

    #[test]
    fn set_at_overwrites_previous_value() {
        let mut list = StatusList::new(2, 8).unwrap();
        list.set_at(2, StatusValue::Revoked).unwrap();
        assert_eq!(list.value_at(2).unwrap(), StatusValue::Revoked);
        list.set_at(2, StatusValue::Suspended).unwrap();
        assert_eq!(list.value_at(2).unwrap(), StatusValue::Suspended);
        list.set_at(2, StatusValue::Valid).unwrap();
        assert_eq!(list.value_at(2).unwrap(), StatusValue::Valid);
    }

    #[test]
    fn set_at_one_bit_resets_only_the_named_slot() {
        let mut list = StatusList::from_raw(1, vec![0b1111_1111]).unwrap();
        list.set_at(5, StatusValue::Valid).unwrap();
        assert_eq!(list.bytes, [0b1101_1111]);
    }

    #[test]
    fn only_a_list_without_slots_is_empty() {
        assert!(StatusList::from_raw(2, Vec::new()).unwrap().is_empty());
        assert!(!StatusList::from_raw(2, vec![0]).unwrap().is_empty());
    }

    #[test]
    fn set_at_does_not_disturb_neighbouring_slots() {
        let mut list = StatusList::new(2, 8).unwrap();
        list.set_at(0, StatusValue::Revoked).unwrap();
        list.set_at(1, StatusValue::Suspended).unwrap();
        list.set_at(2, StatusValue::Revoked).unwrap();
        list.set_at(3, StatusValue::Suspended).unwrap();
        // Rewrite only slot 1; the others must keep their values.
        list.set_at(1, StatusValue::Valid).unwrap();
        assert_eq!(list.value_at(0).unwrap(), StatusValue::Revoked);
        assert_eq!(list.value_at(1).unwrap(), StatusValue::Valid);
        assert_eq!(list.value_at(2).unwrap(), StatusValue::Revoked);
        assert_eq!(list.value_at(3).unwrap(), StatusValue::Suspended);
    }

    #[test]
    fn set_at_rejects_suspended_on_one_bit_list() {
        let mut list = StatusList::new(1, 8).unwrap();
        assert!(matches!(
            list.set_at(0, StatusValue::Suspended).unwrap_err(),
            StatusListError::ValueOutOfRange { raw: 2, bits: 1 }
        ));
    }

    #[test]
    fn set_at_rejects_reserved_value_that_overflows_bits() {
        let mut list = StatusList::new(2, 8).unwrap();
        assert!(matches!(
            list.set_at(0, StatusValue::Reserved(4)).unwrap_err(),
            StatusListError::ValueOutOfRange { raw: 4, bits: 2 }
        ));
    }

    #[test]
    fn set_at_idx_out_of_range() {
        let mut list = StatusList::new(2, 4).unwrap();
        assert!(matches!(
            list.set_at(4, StatusValue::Revoked).unwrap_err(),
            StatusListError::IdxOutOfRange { idx: 4, slots: 4 }
        ));
    }

    #[test]
    fn value_from_emits_bits_and_lst() {
        let list = StatusList::new(2, 8).unwrap();
        let value = Value::from(&list);
        let obj = value.as_object().unwrap();
        assert_eq!(obj.get("bits").and_then(Value::as_u64).unwrap(), 2);
        assert!(obj.get("lst").and_then(Value::as_str).is_some());
    }

    #[test]
    fn value_round_trips_through_try_from() {
        let mut list = StatusList::new(2, 32).unwrap();
        let writes = [
            (0u64, StatusValue::Revoked),
            (1, StatusValue::Suspended),
            (5, StatusValue::Revoked),
            (16, StatusValue::Suspended),
            (31, StatusValue::Revoked),
        ];
        for (idx, value) in writes {
            list.set_at(idx, value).unwrap();
        }
        let serialized = Value::from(&list);
        let decoded = StatusList::try_from(&serialized).unwrap();
        assert_eq!(decoded.bits(), 2);
        assert_eq!(decoded.len(), 32);
        for (idx, expected) in writes {
            assert_eq!(decoded.value_at(idx).unwrap(), expected);
        }
        // Untouched slots remain Valid.
        assert_eq!(decoded.value_at(2).unwrap(), StatusValue::Valid);
        assert_eq!(decoded.value_at(30).unwrap(), StatusValue::Valid);
    }

    #[test]
    fn from_raw_wraps_bytes_unmodified() {
        let raw = vec![0x12, 0x34, 0x56];
        let list = StatusList::from_raw(2, raw.clone()).unwrap();
        assert_eq!(list.bits(), 2);
        assert_eq!(list.as_bytes(), raw.as_slice());
        assert_eq!(list.len(), 12);
    }

    #[test]
    fn from_raw_rejects_unsupported_bits() {
        assert!(matches!(
            StatusList::from_raw(4, vec![0u8; 8]).unwrap_err(),
            StatusListError::UnsupportedBits(4)
        ));
    }

    #[test]
    fn from_raw_round_trips_through_value_serialisation() {
        // Build a list via from_raw, mutate, serialise to JSON, parse
        // back, confirm both the raw bytes and the slot values match.
        let mut list = StatusList::from_raw(2, vec![0u8; 64]).unwrap();
        list.set_at(0, StatusValue::Revoked).unwrap();
        list.set_at(7, StatusValue::Suspended).unwrap();
        list.set_at(255, StatusValue::Revoked).unwrap();

        let original_bytes = list.as_bytes().to_vec();
        let value = Value::from(&list);
        let decoded = StatusList::try_from(&value).unwrap();
        assert_eq!(decoded.as_bytes(), original_bytes.as_slice());
        assert_eq!(decoded.value_at(0).unwrap(), StatusValue::Revoked);
        assert_eq!(decoded.value_at(7).unwrap(), StatusValue::Suspended);
        assert_eq!(decoded.value_at(255).unwrap(), StatusValue::Revoked);
    }

    #[test]
    fn pointer_value_round_trip() {
        let original = StatusListPointer::new(
            SWIYU_STATUS_LIST_TYPE.to_string(),
            42,
            "https://example.com/list.jwt".to_string(),
        );
        let value = Value::from(&original);
        let parsed = StatusListPointer::try_from(&value).unwrap();
        assert_eq!(parsed, original);
    }

    #[test]
    fn status_value_to_u8() {
        assert_eq!(u8::from(StatusValue::Valid), 0);
        assert_eq!(u8::from(StatusValue::Revoked), 1);
        assert_eq!(u8::from(StatusValue::Suspended), 2);
        assert_eq!(u8::from(StatusValue::Reserved(7)), 7);
    }

    #[test]
    fn status_value_from_u8() {
        assert_eq!(StatusValue::from(0u8), StatusValue::Valid);
        assert_eq!(StatusValue::from(1u8), StatusValue::Revoked);
        assert_eq!(StatusValue::from(2u8), StatusValue::Suspended);
        assert_eq!(StatusValue::from(3u8), StatusValue::Reserved(3));
        assert_eq!(StatusValue::from(255u8), StatusValue::Reserved(255));
    }

    #[test]
    fn status_value_u8_round_trip() {
        for raw in 0u8..=255 {
            assert_eq!(u8::from(StatusValue::from(raw)), raw);
        }
    }

    #[test]
    fn header_round_trip() {
        let original = StatusListJwtHeader::new(
            "ES256".to_string(),
            STATUSLIST_JWT_TYP.to_string(),
            "did:webvh:QmAbcxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:example.com#assert-key-01"
                .to_string(),
        );
        let value = Value::from(&original);
        let parsed = StatusListJwtHeader::try_from(&value).unwrap();
        assert_eq!(parsed, original);
        assert_eq!(parsed.alg(), "ES256");
        assert_eq!(parsed.typ(), STATUSLIST_JWT_TYP);
        assert_eq!(
            parsed.kid(),
            "did:webvh:QmAbcxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:example.com#assert-key-01"
        );
    }

    #[test]
    fn header_missing_alg() {
        let v = json!({ "typ": "statuslist+jwt", "kid": "did#k" });
        assert!(matches!(
            StatusListJwtHeader::try_from(&v).unwrap_err(),
            StatusListError::MissingField("alg")
        ));
    }

    #[test]
    fn header_rejects_non_object() {
        assert!(matches!(
            StatusListJwtHeader::try_from(&json!("nope")).unwrap_err(),
            StatusListError::InvalidFieldType("header")
        ));
    }

    #[test]
    fn payload_round_trip() {
        let mut list = StatusList::new(2, 32).unwrap();
        list.set_at(3, StatusValue::Suspended).unwrap();
        list.set_at(5, StatusValue::Revoked).unwrap();

        let original = StatusListJwtPayload::new(
            "did:webvh:QmAbcxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:example.com".to_string(),
            "https://status-reg.example.com/lists/abc.jwt".to_string(),
            1_700_000_000,
            Some(1_800_000_000),
            list,
        );
        let value = Value::from(&original);
        let parsed = StatusListJwtPayload::try_from(&value).unwrap();
        assert_eq!(
            parsed.iss(),
            "did:webvh:QmAbcxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:example.com"
        );
        assert_eq!(parsed.sub(), "https://status-reg.example.com/lists/abc.jwt");
        assert_eq!(parsed.iat(), 1_700_000_000);
        assert_eq!(parsed.exp(), Some(1_800_000_000));
        assert_eq!(parsed.list().bits(), 2);
        assert_eq!(parsed.list().value_at(3).unwrap(), StatusValue::Suspended);
        assert_eq!(parsed.list().value_at(5).unwrap(), StatusValue::Revoked);
        assert_eq!(parsed.list().value_at(0).unwrap(), StatusValue::Valid);
    }

    #[test]
    fn payload_omits_exp_when_none() {
        let payload = StatusListJwtPayload::new(
            "iss".to_string(),
            "sub".to_string(),
            1,
            None,
            StatusList::new(2, 8).unwrap(),
        );
        let value = Value::from(&payload);
        assert!(value.as_object().unwrap().get("exp").is_none());
        let parsed = StatusListJwtPayload::try_from(&value).unwrap();
        assert_eq!(parsed.exp(), None);
    }

    #[test]
    fn payload_accepts_null_exp() {
        let v = json!({
            "iss": "iss",
            "sub": "sub",
            "iat": 1,
            "exp": null,
            "status_list": Value::from(&StatusList::new(2, 8).unwrap()),
        });
        let parsed = StatusListJwtPayload::try_from(&v).unwrap();
        assert_eq!(parsed.exp(), None);
    }

    #[test]
    fn payload_missing_iss() {
        let v = json!({
            "sub": "sub",
            "iat": 1,
            "status_list": Value::from(&StatusList::new(2, 8).unwrap()),
        });
        assert!(matches!(
            StatusListJwtPayload::try_from(&v).unwrap_err(),
            StatusListError::MissingField("iss")
        ));
    }

    #[test]
    fn payload_missing_status_list() {
        let v = json!({ "iss": "iss", "sub": "sub", "iat": 1 });
        assert!(matches!(
            StatusListJwtPayload::try_from(&v).unwrap_err(),
            StatusListError::MissingField("status_list")
        ));
    }

    #[test]
    fn payload_iat_wrong_type() {
        let v = json!({
            "iss": "iss",
            "sub": "sub",
            "iat": "not-a-number",
            "status_list": Value::from(&StatusList::new(2, 8).unwrap()),
        });
        assert!(matches!(
            StatusListJwtPayload::try_from(&v).unwrap_err(),
            StatusListError::InvalidFieldType("iat")
        ));
    }

    #[test]
    fn payload_propagates_inner_status_list_errors() {
        let v = json!({
            "iss": "iss",
            "sub": "sub",
            "iat": 1,
            "status_list": { "bits": 2 },
        });
        assert!(matches!(
            StatusListJwtPayload::try_from(&v).unwrap_err(),
            StatusListError::MissingField("lst")
        ));
    }

    #[test]
    fn swiyu_profile_constants_have_expected_shape() {
        assert_eq!(SWIYU_STATUS_LIST_TYPE, "SwissTokenStatusList-1.0");
        assert_eq!(SWIYU_STATUS_LIST_BITS, 2);
        assert_eq!(SWIYU_STATUS_LIST_CAPACITY, 131_072);
        assert_eq!(STATUSLIST_JWT_TYP, "statuslist+jwt");
        // The SWIYU profile must round-trip through the StatusList constructor.
        let list = StatusList::new(SWIYU_STATUS_LIST_BITS, SWIYU_STATUS_LIST_CAPACITY).unwrap();
        assert_eq!(list.as_bytes().len(), 32_768);
    }
}
