// Multibase strings in the base58btc encoding (prefix `z`), the only multibase
// encoding used by multikeys and `eddsa-jcs-2022` proof values.

use bs58::decode;

const BASE58BTC_PREFIX: char = 'z';

/// The reason why a text is not a multibase string in base58btc.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum MultibaseError {
    /// The text is empty.
    #[error("empty multibase string")]
    Empty,
    /// The first character, given as value, is not `z`, the prefix of base58btc.
    #[error("unsupported multibase prefix '{0}'; only 'z' (base58btc) is supported")]
    UnsupportedPrefix(char),
    /// The text after the prefix is not base58btc.
    #[error("invalid base58btc encoding: {0}")]
    InvalidBase58(#[source] decode::Error),
    /// The text is longer than anything that is supported at this place.
    #[error("multibase string has {length} bytes, at most {max_length} are supported")]
    TooLong {
        /// The length of the text in bytes.
        length: usize,
        /// The largest length that is accepted.
        max_length: usize,
    },
}

pub(crate) fn encode_base58btc(bytes: &[u8]) -> String {
    format!("{BASE58BTC_PREFIX}{}", bs58::encode(bytes).into_string())
}

// Decoding base58 takes quadratic time: minutes for a text as long as the largest accepted DID log.
// So every caller has to say how long the text can be.
pub(crate) fn decode_base58btc(
    multibase: &str,
    max_length: usize,
) -> Result<Vec<u8>, MultibaseError> {
    if multibase.len() > max_length {
        return Err(MultibaseError::TooLong {
            length: multibase.len(),
            max_length,
        });
    }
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
        assert_eq!(decode_base58btc(&encoded, 100).unwrap(), bytes);
    }

    #[test]
    fn rejects_an_empty_string() {
        assert_eq!(decode_base58btc("", 100), Err(MultibaseError::Empty));
    }

    #[test]
    fn rejects_another_multibase_prefix() {
        assert_eq!(
            decode_base58btc("mAAAA", 100),
            Err(MultibaseError::UnsupportedPrefix('m'))
        );
    }

    #[test]
    fn rejects_characters_outside_the_base58_alphabet() {
        assert!(matches!(
            decode_base58btc("z0OIl", 100),
            Err(MultibaseError::InvalidBase58(_))
        ));
    }

    // The invalid character at the end shows whether the text was decoded.
    #[test]
    fn rejects_a_too_long_string_without_decoding_it() {
        assert!(decode_base58btc("z2222", 5).is_ok());
        assert_eq!(
            decode_base58btc("z22220", 5),
            Err(MultibaseError::TooLong {
                length: 6,
                max_length: 5
            })
        );
    }
}
