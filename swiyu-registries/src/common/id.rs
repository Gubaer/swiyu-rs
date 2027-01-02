use super::RegistryError;

// Ids become path segments. Without the check, an id such as `../x` or `x?y` would send the
// request, and the access token with it, to another endpoint. `name` says which id it is, for the
// error message.
pub(crate) fn check_id(name: &'static str, id: &str) -> Result<(), RegistryError> {
    let is_valid = !id.is_empty()
        && id
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_'));
    if is_valid {
        Ok(())
    } else {
        Err(RegistryError::InvalidId {
            name,
            id: id.to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuids_and_plain_names_are_accepted() {
        for id in ["fce949f2-32c4-4915-8b60-0ee2f705231d", "partner_1"] {
            assert!(check_id("partner id", id).is_ok());
        }
    }

    #[test]
    fn ids_that_would_change_the_path_are_rejected() {
        for id in [
            "", ".", "..", "../admin", "a/b", "a?b", "a#b", "a%2Fb", "a b", "ä",
        ] {
            let error = check_id("partner id", id).unwrap_err();
            assert!(matches!(error, RegistryError::InvalidId { .. }), "{id}");
            assert!(!error.is_retryable());
        }
    }
}
