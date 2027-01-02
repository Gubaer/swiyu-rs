use std::error::Error as _;

const MAX_BODY_CHARS_IN_MESSAGE: usize = 200;

/// The reason why a call to a registry failed.
///
/// [`is_retryable`][Self::is_retryable] tells temporary failures from permanent ones.
///
/// See the [crate documentation][crate#errors-and-retries] for an example.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RegistryError {
    /// The request could not be sent, or the response not be read.
    ///
    /// The registry may have carried out the request nevertheless.
    #[error("transport error: {}", with_root_cause(.0))]
    Transport(#[source] reqwest::Error),

    /// The registry answered with a status other than 2xx. By default, redirects are not followed
    /// and end up here too.
    #[error("registry returned HTTP {status}: {}", body_excerpt(body))]
    HttpStatus {
        /// The HTTP status code.
        status: u16,
        /// The first 8 KiB of the response body, as sent by the server. The error message only
        /// contains the start, with control characters escaped.
        body: String,
    },

    /// The response body is too large.
    #[error("response exceeds {max_bytes} bytes")]
    ResponseTooLarge {
        /// The largest size that is accepted.
        max_bytes: usize,
    },

    /// The response body is not the expected JSON.
    #[error("{context} is not the expected JSON: {source}")]
    Json {
        /// What the body should have been.
        context: &'static str,
        /// The error of the JSON parser.
        #[source]
        source: serde_json::Error,
    },

    /// A list has more pages than the client reads.
    #[error(
        "registry reports {total_pages} pages of {context}, more than the {max_pages} supported"
    )]
    TooManyPages {
        /// What the list contains.
        context: &'static str,
        /// The number of pages according to the registry.
        total_pages: u32,
        /// The largest number of pages that is read.
        max_pages: u32,
    },

    /// The registry created an identifier entry, but the URL in its answer, given as value, does
    /// not contain the id of the entry.
    #[error("cannot extract the identifier from identifierRegistryUrl {0:?}")]
    NoIdentifierInUrl(String),

    /// The base URL given to a client cannot be used.
    #[error("invalid base URL {url:?}: {reason}")]
    InvalidBaseUrl {
        /// The URL, or `***` if it may contain credentials.
        url: String,
        /// What is wrong with it.
        reason: &'static str,
    },

    /// An id given to a method contains other characters than ASCII letters, digits, `-` and `_`,
    /// or is empty. No request was sent.
    #[error("invalid {name} {id:?}: only letters, digits, '-' and '_' are allowed")]
    InvalidId {
        /// Which id it is.
        name: &'static str,
        /// The rejected id.
        id: String,
    },
}

impl RegistryError {
    /// Whether the failure may be temporary: a transport error, HTTP 429 or HTTP 5xx.
    ///
    /// This says nothing about whether it is safe to repeat the call. The registry may have carried
    /// out a request whose response was lost, so that repeating
    /// [`allocate_identifier_entry`][allocate] or [`submit_vqps`][submit] can create a second entry
    /// or statement. The documentation of each method says whether it is idempotent.
    ///
    /// [allocate]: crate::IdentifierRegistryClient::allocate_identifier_entry
    /// [submit]: crate::TrustRegistryApiClient::submit_vqps
    pub fn is_retryable(&self) -> bool {
        match self {
            // A request that cannot be built or is redirected in circles fails every time.
            Self::Transport(error) => !error.is_builder() && !error.is_redirect(),
            Self::HttpStatus { status, .. } => *status == 429 || (500..600).contains(status),
            Self::ResponseTooLarge { .. }
            | Self::Json { .. }
            | Self::TooManyPages { .. }
            | Self::NoIdentifierInUrl(_)
            | Self::InvalidBaseUrl { .. }
            | Self::InvalidId { .. } => false,
        }
    }
}

// The message of a `reqwest::Error` leaves out the cause, such as a refused connection.
fn with_root_cause(error: &reqwest::Error) -> String {
    let Some(mut cause) = error.source() else {
        return error.to_string();
    };
    while let Some(source) = cause.source() {
        cause = source;
    }
    format!("{error}: {cause}")
}

// The start of a response body, on one line. Control characters, and the characters that reorder
// bidirectional text, could change what a terminal shows.
fn body_excerpt(body: &str) -> String {
    let mut excerpt = String::new();
    for (index, character) in body.chars().enumerate() {
        if index == MAX_BODY_CHARS_IN_MESSAGE {
            excerpt.push('…');
            break;
        }
        let reorders_text = matches!(character, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
        if character.is_control() || reorders_text {
            excerpt.extend(character.escape_default());
        } else {
            excerpt.push(character);
        }
    }
    excerpt
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(body: &str) -> String {
        let error = RegistryError::HttpStatus {
            status: 400,
            body: body.to_string(),
        };
        error.to_string()
    }

    #[test]
    fn short_body_is_part_of_the_message() {
        assert_eq!(
            message(r#"{"message":"ungültig"}"#),
            r#"registry returned HTTP 400: {"message":"ungültig"}"#
        );
    }

    #[test]
    fn long_body_is_shortened_in_the_message() {
        let expected = format!("registry returned HTTP 400: {}…", "ä".repeat(200));
        assert_eq!(message(&"ä".repeat(201)), expected);
    }

    #[test]
    fn control_characters_are_escaped_in_the_message() {
        assert_eq!(
            message("a\n\u{1b}[2J\u{202e}b"),
            "registry returned HTTP 400: a\\n\\u{1b}[2J\\u{202e}b"
        );
    }

    #[tokio::test]
    async fn transport_message_names_the_root_cause() {
        // Nothing listens on port 1.
        let error = reqwest::get("http://127.0.0.1:1").await.unwrap_err();
        let error = RegistryError::Transport(error);
        assert!(error.to_string().contains("refused"), "{error}");
        assert!(error.is_retryable());
    }

    #[tokio::test]
    async fn a_request_that_cannot_be_built_is_not_retryable() {
        let error = reqwest::get("not a url").await.unwrap_err();
        assert!(!RegistryError::Transport(error).is_retryable());
    }
}
