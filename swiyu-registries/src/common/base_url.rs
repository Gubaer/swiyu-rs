use reqwest::Url;

use super::RegistryError;

pub(crate) fn parse_https_base_url(base_url: &str) -> Result<String, RegistryError> {
    let parsed = parse_base_url(base_url)?;
    if !parsed.starts_with("https://") {
        return Err(invalid(base_url, "the scheme must be https"));
    }
    Ok(parsed)
}

// Returns the URL without a trailing slash, so that every endpoint can append a path starting with
// `/`.
pub(crate) fn parse_base_url(base_url: &str) -> Result<String, RegistryError> {
    let Ok(url) = Url::parse(base_url) else {
        return Err(invalid(base_url, "it is not an absolute URL"));
    };
    if !matches!(url.scheme(), "http" | "https") {
        return Err(invalid(base_url, "the scheme must be https"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(invalid(base_url, "it must not contain credentials"));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(invalid(
            base_url,
            "it must not contain a query or a fragment",
        ));
    }
    Ok(url.as_str().trim_end_matches('/').to_string())
}

fn invalid(base_url: &str, reason: &'static str) -> RegistryError {
    // Credentials in the URL must not end up in an error message.
    let url = if base_url.contains('@') {
        "***"
    } else {
        base_url
    };
    RegistryError::InvalidBaseUrl {
        url: url.to_string(),
        reason,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trailing_slashes_are_removed() {
        for url in ["https://registry.example", "https://registry.example//"] {
            assert_eq!(
                parse_https_base_url(url).unwrap(),
                "https://registry.example"
            );
        }
        assert_eq!(
            parse_https_base_url("https://registry.example/path/").unwrap(),
            "https://registry.example/path"
        );
    }

    #[test]
    fn plain_http_is_only_accepted_without_the_https_rule() {
        let url = "http://127.0.0.1:8080";
        assert_eq!(parse_base_url(url).unwrap(), url);
        assert!(parse_https_base_url(url).is_err());
    }

    #[test]
    fn unusable_urls_are_rejected() {
        for url in [
            "",
            "registry.example",
            "https://",
            "ftp://registry.example",
            "https://registry.example?a=b",
            "https://registry.example#a",
        ] {
            let error = parse_https_base_url(url).unwrap_err();
            assert!(
                matches!(error, RegistryError::InvalidBaseUrl { .. }),
                "{url}"
            );
            assert!(!error.is_retryable());
        }
    }

    #[test]
    fn credentials_are_rejected_and_not_repeated() {
        for url in [
            "https://user:secret@registry.example",
            "https://user:secret@",
        ] {
            let error = parse_https_base_url(url).unwrap_err();
            assert!(!format!("{error} {error:?}").contains("secret"));
        }
    }
}
