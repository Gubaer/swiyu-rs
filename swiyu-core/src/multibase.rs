// Multibase strings in the base58btc encoding (prefix `z`), the only multibase
// encoding used by multikeys and `eddsa-jcs-2022` proof values.

use std::error::Error;
use std::fmt;

use bs58::decode;

const BASE58BTC_PREFIX: char = 'z';

#[derive(Debug, PartialEq)]
pub enum MultibaseError {
    Empty,
    UnsupportedPrefix(char),
    InvalidBase58(decode::Error),
}

impl fmt::Display for MultibaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "empty multibase string"),
            Self::UnsupportedPrefix(prefix) => write!(
                f,
                "unsupported multibase prefix '{prefix}'; only 'z' (base58btc) is supported"
            ),
            Self::InvalidBase58(error) => write!(f, "invalid base58btc encoding: {error}"),
        }
    }
}

impl Error for MultibaseError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidBase58(source) => Some(source),
            Self::Empty | Self::UnsupportedPrefix(_) => None,
        }
    }
}

pub(crate) fn encode_base58btc(bytes: &[u8]) -> String {
    format!("{BASE58BTC_PREFIX}{}", bs58::encode(bytes).into_string())
}

pub(crate) fn decode_base58btc(multibase: &str) -> Result<Vec<u8>, MultibaseError> {
    let mut characters = multibase.chars();
    match characters.next() {
        None => Err(MultibaseError::Empty),
        Some(BASE58BTC_PREFIX) => bs58::decode(characters.as_str())
            .into_vec()
            .map_err(MultibaseError::InvalidBase58),
        Some(prefix) => Err(MultibaseError::UnsupportedPrefix(prefix)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_bytes() {
        let bytes = [0x00, 0xed, 0x01, 0xff];
        let encoded = encode_base58btc(&bytes);
        assert!(encoded.starts_with('z'));
        assert_eq!(decode_base58btc(&encoded).unwrap(), bytes);
    }

    #[test]
    fn rejects_an_empty_string() {
        assert_eq!(decode_base58btc(""), Err(MultibaseError::Empty));
    }

    #[test]
    fn rejects_another_multibase_prefix() {
        assert_eq!(
            decode_base58btc("mAAAA"),
            Err(MultibaseError::UnsupportedPrefix('m'))
        );
    }

    #[test]
    fn rejects_characters_outside_the_base58_alphabet() {
        assert!(matches!(
            decode_base58btc("z0OIl"),
            Err(MultibaseError::InvalidBase58(_))
        ));
    }
}
