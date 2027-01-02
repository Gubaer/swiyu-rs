use std::io::{self, Read};
use std::time::{Duration, Instant};

use reqwest::blocking::Client;

// Generous compared to realistic responses (DID logs in the hundreds of KB, trust
// statements and status lists in the tens of KB), but keeps a misbehaving server
// from streaming the process to death.
const MAX_BYTES: usize = 1024 * 1024;

// Long HTML error pages would make the error message unreadable.
const FETCH_BODY_SNIPPET: usize = 200;

// The same as the timeout for the headers, the default of a blocking client.
const BODY_TIMEOUT: Duration = Duration::from_secs(30);

// Whether `NotFound` is an error is the caller's call: the trust registry treats
// it as "no statements", the DID-log fetcher as an error.
pub(crate) enum FetchOutcome {
    Ok(String),
    NotFound,
}

#[derive(Debug, thiserror::Error)]
pub enum FetchError {
    #[error("cannot set up the HTTP client: {0}")]
    Client(#[source] reqwest::Error),
    #[error("cannot fetch '{url}': {source}")]
    Http {
        url: String,
        #[source]
        source: reqwest::Error,
    },
    #[error("'{url}' returned {status}: {body}")]
    HttpStatus {
        url: String,
        status: u16,
        body: String,
    },
    #[error("response from '{url}' exceeds {max_bytes} bytes")]
    TooLarge { url: String, max_bytes: usize },
    #[error("response from '{url}' is not valid UTF-8")]
    NonUtf8 { url: String },
    #[error("reading response body for '{url}' failed: {source}")]
    Io {
        url: String,
        #[source]
        source: io::Error,
    },
}

// A client that refuses plain HTTP, also as the target of a redirect. Signatures do not protect
// against a network attacker who replays an older DID log or status list.
pub(crate) fn https_client() -> Result<Client, FetchError> {
    Client::builder()
        .https_only(true)
        .build()
        .map_err(FetchError::Client)
}

pub(crate) fn fetch_text(client: &Client, url: &str) -> Result<FetchOutcome, FetchError> {
    let response = client.get(url).send().map_err(|e| FetchError::Http {
        url: url.to_string(),
        source: e,
    })?;

    let status = response.status();
    if status.as_u16() == 404 {
        return Ok(FetchOutcome::NotFound);
    }
    if !status.is_success() {
        // A character has at most four bytes. Without a readable body, the status is enough.
        let body = read_body(response, 4 * FETCH_BODY_SNIPPET, BODY_TIMEOUT).unwrap_or_default();
        let snippet = String::from_utf8_lossy(&body)
            .chars()
            .take(FETCH_BODY_SNIPPET)
            .collect();
        return Err(FetchError::HttpStatus {
            url: url.to_string(),
            status: status.as_u16(),
            body: snippet,
        });
    }

    let buf =
        read_body(response, MAX_BYTES + 1, BODY_TIMEOUT).map_err(|source| FetchError::Io {
            url: url.to_string(),
            source,
        })?;

    if buf.len() > MAX_BYTES {
        return Err(FetchError::TooLarge {
            url: url.to_string(),
            max_bytes: MAX_BYTES,
        });
    }

    let text = String::from_utf8(buf).map_err(|_| FetchError::NonUtf8 {
        url: url.to_string(),
    })?;
    Ok(FetchOutcome::Ok(text))
}

// The timeout of a blocking client applies to each read, so a server that sends single bytes could
// keep the command waiting for days.
fn read_body(body: impl Read, max_bytes: usize, timeout: Duration) -> io::Result<Vec<u8>> {
    let deadline = Instant::now() + timeout;
    let mut body = body.take(max_bytes as u64);
    let mut bytes = Vec::new();
    let mut chunk = [0; 8 * 1024];
    loop {
        let length = body.read(&mut chunk)?;
        if length == 0 {
            return Ok(bytes);
        }
        bytes.extend_from_slice(&chunk[..length]);
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("the response took longer than {} s", timeout.as_secs()),
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::thread;

    use super::*;
    use crate::cmd::block_on;
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn serve(response: ResponseTemplate) -> MockServer {
        block_on(async {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .respond_with(response)
                .mount(&server)
                .await;
            server
        })
    }

    #[test]
    fn https_client_refuses_plain_http() {
        let server = serve(ResponseTemplate::new(200));

        let result = fetch_text(&https_client().unwrap(), &server.uri());

        assert!(matches!(result, Err(FetchError::Http { .. })));
        let requests = block_on(server.received_requests()).unwrap();
        assert!(requests.is_empty());
    }

    #[test]
    fn body_up_to_the_limit_is_returned() {
        let body = "a".repeat(MAX_BYTES);
        let server = serve(ResponseTemplate::new(200).set_body_string(body.clone()));
        match fetch_text(&Client::new(), &server.uri()).unwrap() {
            FetchOutcome::Ok(text) => assert!(text == body),
            FetchOutcome::NotFound => panic!("expected Ok"),
        }
    }

    #[test]
    fn body_over_the_limit_is_rejected() {
        let body = "a".repeat(MAX_BYTES + 1);
        let server = serve(ResponseTemplate::new(200).set_body_string(body));
        assert!(matches!(
            fetch_text(&Client::new(), &server.uri()),
            Err(FetchError::TooLarge { .. })
        ));
    }

    #[test]
    fn not_found_is_an_outcome_not_an_error() {
        let server = serve(ResponseTemplate::new(404));
        assert!(matches!(
            fetch_text(&Client::new(), &server.uri()),
            Ok(FetchOutcome::NotFound)
        ));
    }

    #[test]
    fn other_status_is_an_error_with_a_shortened_body() {
        let server = serve(ResponseTemplate::new(503).set_body_string("ä".repeat(1000)));
        match fetch_text(&Client::new(), &server.uri()) {
            Err(FetchError::HttpStatus { status, body, .. }) => {
                assert_eq!(status, 503);
                assert_eq!(body, "ä".repeat(FETCH_BODY_SNIPPET));
            }
            _ => panic!("expected HttpStatus"),
        }
    }

    struct SlowBody;

    impl Read for SlowBody {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            thread::sleep(Duration::from_millis(5));
            buffer[0] = b'a';
            Ok(1)
        }
    }

    #[test]
    fn body_that_arrives_too_slowly_is_an_error() {
        let error = read_body(SlowBody, 100, Duration::from_millis(50)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn body_that_is_not_utf8_is_rejected() {
        let server = serve(ResponseTemplate::new(200).set_body_bytes(vec![0xff, 0xfe]));
        assert!(matches!(
            fetch_text(&Client::new(), &server.uri()),
            Err(FetchError::NonUtf8 { .. })
        ));
    }
}
