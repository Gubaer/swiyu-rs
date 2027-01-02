use std::fmt;

use zeroize::Zeroizing;

/// An access token for the protected API of a registry, sent as bearer token.
///
/// SWIYU issues it through OAuth2; getting and refreshing it is up to the caller. `Debug` does not
/// show the token, and its memory is overwritten when it is dropped. Copies made while sending a
/// request are not.
///
/// # Examples
///
/// ```
/// use swiyu_registries::AccessToken;
///
/// let token = AccessToken::new("secret".to_string());
/// assert_eq!(format!("{token:?}"), "AccessToken(***)");
/// ```
#[derive(Clone)]
pub struct AccessToken(Zeroizing<String>);

impl AccessToken {
    /// Wraps a token. It is not checked; a registry answers an invalid or expired one with HTTP
    /// 401.
    pub fn new(token: String) -> Self {
        Self(Zeroizing::new(token))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for AccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccessToken(***)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_does_not_leak_token() {
        let token = AccessToken::new("super-secret-value".to_string());
        let debug = format!("{token:?}");
        assert!(!debug.contains("super-secret-value"));
        assert_eq!(debug, "AccessToken(***)");
    }

    #[test]
    fn as_str_round_trips() {
        let token = AccessToken::new("abc123".to_string());
        assert_eq!(token.as_str(), "abc123");
    }
}
