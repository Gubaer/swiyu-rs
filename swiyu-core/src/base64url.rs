// Decodes base64url without padding, the encoding of JWS segments and JWK fields.

use base64::DecodeError;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

/// The reason why a text is not base64url without padding.
// Hides the error of the `base64` crate, so that its updates do not change the public API.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(transparent)]
pub struct Base64UrlError(DecodeError);

pub(crate) fn decode(text: &str) -> Result<Vec<u8>, Base64UrlError> {
    URL_SAFE_NO_PAD.decode(text).map_err(Base64UrlError)
}
