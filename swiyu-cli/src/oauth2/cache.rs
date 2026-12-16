use std::collections::BTreeMap;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::OAuth2Error;
use super::credentials::EXPIRY_MARGIN_SECS;

const CACHE_PATH_VARIABLE: &str = "SWIYU_CLI_TOKEN_CACHE";

/// Tokens persisted between runs, keyed by customer key.
///
/// The SWIYU realm rotates the refresh token on every grant and the previous
/// one stops working shortly after, so the rotated value must be kept. Caching
/// the access token as well means swiyu-cli refreshes about once per access-token
/// lifetime instead of on every run.
#[derive(Default, Serialize, Deserialize)]
pub(super) struct TokenCache {
    entries: BTreeMap<String, CacheEntry>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct CacheEntry {
    /// SHA-256 of the bootstrap refresh token the entry descends from. A
    /// different bootstrap token in the environment means the user re-seeded
    /// from the portal, which invalidates the entry.
    pub(super) seed_sha256: String,
    pub(super) refresh_token: String,
    pub(super) access_token: String,
    pub(super) access_token_expires_at: u64,
}

impl TokenCache {
    pub(super) fn valid_access_token(
        &self,
        customer_key: &str,
        seed_sha256: &str,
        now: u64,
    ) -> Option<String> {
        let entry = self.entry_for_seed(customer_key, seed_sha256)?;
        if entry.access_token_expires_at > now + EXPIRY_MARGIN_SECS {
            Some(entry.access_token.clone())
        } else {
            None
        }
    }

    pub(super) fn refresh_token(&self, customer_key: &str, seed_sha256: &str) -> Option<String> {
        let entry = self.entry_for_seed(customer_key, seed_sha256)?;
        Some(entry.refresh_token.clone())
    }

    pub(super) fn store(&mut self, customer_key: &str, entry: CacheEntry) {
        self.entries.insert(customer_key.to_string(), entry);
    }

    fn entry_for_seed(&self, customer_key: &str, seed_sha256: &str) -> Option<&CacheEntry> {
        let entry = self.entries.get(customer_key)?;
        if entry.seed_sha256 == seed_sha256 {
            Some(entry)
        } else {
            None
        }
    }
}

pub(super) fn seed_sha256(bootstrap_refresh_token: &str) -> String {
    let digest = Sha256::digest(bootstrap_refresh_token.as_bytes());
    format!("{digest:x}")
}

/// `SWIYU_CLI_TOKEN_CACHE` if set, otherwise `~/.swiyu-cli/tokens.json`.
pub(super) fn default_path() -> Result<PathBuf, OAuth2Error> {
    if let Ok(path) = std::env::var(CACHE_PATH_VARIABLE)
        && !path.trim().is_empty()
    {
        return Ok(PathBuf::from(path));
    }
    let home = dirs::home_dir().ok_or(OAuth2Error::HomeDirNotFound)?;
    Ok(home.join(".swiyu-cli").join("tokens.json"))
}

pub(super) fn load(path: &Path) -> Result<TokenCache, OAuth2Error> {
    let contents = match std::fs::read_to_string(path) {
        Ok(contents) => contents,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(TokenCache::default()),
        Err(error) => return Err(cache_error(path, error.to_string())),
    };
    serde_json::from_str(&contents).map_err(|error| {
        cache_error(
            path,
            format!("cannot parse ({error}); delete the file to start over"),
        )
    })
}

/// Writes the cache to a temporary sibling file and renames it into place, so
/// an interrupted run never leaves a truncated cache behind.
pub(super) fn save(path: &Path, cache: &TokenCache) -> Result<(), OAuth2Error> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|error| cache_error(path, error.to_string()))?;
    }
    let json = serde_json::to_string_pretty(cache)
        .map_err(|error| cache_error(path, error.to_string()))?;

    let mut temporary_name = path.as_os_str().to_owned();
    temporary_name.push(".tmp");
    let temporary_path = PathBuf::from(temporary_name);

    write_private_file(&temporary_path, json.as_bytes())
        .map_err(|error| cache_error(path, error.to_string()))?;
    std::fs::rename(&temporary_path, path).map_err(|error| cache_error(path, error.to_string()))
}

fn write_private_file(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    // On Windows the file gets default permissions; the user profile directory
    // is not readable by other local accounts by default.
    options.open(path)?.write_all(contents)
}

fn cache_error(path: &Path, reason: String) -> OAuth2Error {
    OAuth2Error::Cache {
        path: path.to_path_buf(),
        reason,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn entry(seed: &str, expires_at: u64) -> CacheEntry {
        CacheEntry {
            seed_sha256: seed_sha256(seed),
            refresh_token: "rotated".to_string(),
            access_token: "access".to_string(),
            access_token_expires_at: expires_at,
        }
    }

    #[test]
    fn missing_file_loads_as_empty_cache() {
        let directory = tempfile::tempdir().unwrap();
        let cache = load(&directory.path().join("tokens.json")).unwrap();
        assert!(cache.entries.is_empty());
    }

    #[test]
    fn seed_sha256_is_lowercase_hex() {
        assert_eq!(
            seed_sha256("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn save_then_load_round_trips() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("nested").join("tokens.json");
        let mut cache = TokenCache::default();
        cache.store("key-A", entry("seed", NOW + 3600));
        save(&path, &cache).unwrap();

        let loaded = load(&path).unwrap();
        let seed = seed_sha256("seed");
        assert_eq!(
            loaded.refresh_token("key-A", &seed).as_deref(),
            Some("rotated")
        );
        assert_eq!(
            loaded.valid_access_token("key-A", &seed, NOW).as_deref(),
            Some("access")
        );
    }

    #[cfg(unix)]
    #[test]
    fn saved_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("tokens.json");
        save(&path, &TokenCache::default()).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn corrupt_file_is_an_error() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("tokens.json");
        std::fs::write(&path, "not json").unwrap();
        assert!(matches!(load(&path), Err(OAuth2Error::Cache { .. })));
    }

    #[test]
    fn access_token_inside_the_margin_is_not_returned() {
        let mut cache = TokenCache::default();
        cache.store("key-A", entry("seed", NOW + EXPIRY_MARGIN_SECS));
        assert!(
            cache
                .valid_access_token("key-A", &seed_sha256("seed"), NOW)
                .is_none()
        );
    }

    #[test]
    fn different_seed_ignores_the_entry() {
        let mut cache = TokenCache::default();
        cache.store("key-A", entry("old-seed", NOW + 3600));
        let new_seed = seed_sha256("new-seed");
        assert!(cache.valid_access_token("key-A", &new_seed, NOW).is_none());
        assert!(cache.refresh_token("key-A", &new_seed).is_none());
    }

    #[test]
    fn other_customer_key_is_not_returned() {
        let mut cache = TokenCache::default();
        cache.store("key-A", entry("seed", NOW + 3600));
        assert!(cache.refresh_token("key-B", &seed_sha256("seed")).is_none());
    }
}
