// The keys a DID commits to for its next log entry (key pre-rotation).

use std::fs;
use std::io;
use std::path::{self, Path, PathBuf};

use ed25519_dalek::SigningKey as Ed25519SigningKey;
use tracing::debug;

use swiyu_core::diddoc::public_keys::ed25519_verifying_key_to_multikey;
use swiyu_core::didlog::scid::derive_key_hash;

use crate::cmd::file::{self, OutputError};
use crate::crypto::{
    CryptoError, generate_eddsa_key_pair, read_public_key_eddsa, write_new_private_key_eddsa,
};

#[derive(Debug, Default)]
pub struct NextKeyArgs {
    // Generate a next key and write its private key to this file.
    pub key_out: Option<PathBuf>,
    pub public_keys: Vec<PathBuf>,
}

#[derive(Debug, thiserror::Error)]
pub enum NextKeyError {
    #[error(
        "--next-key-out: '{}' already exists; it may hold a key that is still needed, so it is never overwritten, not even with --force", path.display()
    )]
    FileExists { path: PathBuf },
    #[error("--next-key-out and the DID log are the same file '{}'", path.display())]
    SameFileAsLog { path: PathBuf },
    #[error("--next-key-out: {0}")]
    Output(#[source] OutputError),
    #[error("--next-key-out: cannot write '{}': {source}", path.display())]
    WriteKey {
        path: PathBuf,
        #[source]
        source: CryptoError,
    },
    #[error("--next-public-key: cannot read '{}': {source}", path.display())]
    PublicKey {
        path: PathBuf,
        #[source]
        source: CryptoError,
    },
    #[error(
        "--next-public-key: the key in '{}' is or was an authorized key of this DID, or is given twice; pass a new key", path.display()
    )]
    NotNew { path: PathBuf },
}

impl NextKeyArgs {
    pub(super) fn is_empty(&self) -> bool {
        self.key_out.is_none() && self.public_keys.is_empty()
    }

    // Reads and generates the keys without writing anything. `used_multikeys` are the authorized
    // keys the DID has had so far, including the one the new entry announces. `log_out` is the file
    // the DID log goes to.
    pub(super) fn prepare(
        &self,
        used_multikeys: &[String],
        log_out: Option<&Path>,
    ) -> Result<NextKeys, NextKeyError> {
        let mut multikeys: Vec<String> = Vec::new();
        for path in &self.public_keys {
            let key = read_public_key_eddsa(path).map_err(|source| NextKeyError::PublicKey {
                path: path.clone(),
                source,
            })?;
            let multikey = ed25519_verifying_key_to_multikey(key.as_bytes());
            if used_multikeys.contains(&multikey) || multikeys.contains(&multikey) {
                return Err(NextKeyError::NotNew { path: path.clone() });
            }
            multikeys.push(multikey);
        }

        let mut generated = None;
        if let Some(path) = &self.key_out {
            if path.exists() {
                return Err(NextKeyError::FileExists { path: path.clone() });
            }
            file::check_output(path, false).map_err(NextKeyError::Output)?;
            if log_out.is_some_and(|log_out| is_same_new_file(path, log_out)) {
                return Err(NextKeyError::SameFileAsLog { path: path.clone() });
            }
            debug!("generating the next Ed25519 key pair");
            let (key, public_key) = generate_eddsa_key_pair();
            multikeys.push(ed25519_verifying_key_to_multikey(public_key.as_bytes()));
            generated = Some((key, path.clone()));
        }

        let hashes = multikeys
            .iter()
            .map(|multikey| derive_key_hash(multikey))
            .collect();
        Ok(NextKeys { generated, hashes })
    }
}

// Whether two files that need not exist yet are the same. With `--force` the DID log would
// overwrite the only copy of the next key.
fn is_same_new_file(first: &Path, second: &Path) -> bool {
    match (resolve_directory(first), resolve_directory(second)) {
        (Ok(first), Ok(second)) => first == second,
        _ => false,
    }
}

fn resolve_directory(path: &Path) -> io::Result<PathBuf> {
    let path = path::absolute(path)?;
    match (path.parent(), path.file_name()) {
        (Some(directory), Some(name)) => Ok(fs::canonicalize(directory)?.join(name)),
        _ => Ok(path),
    }
}

pub(super) struct NextKeys {
    generated: Option<(Ed25519SigningKey, PathBuf)>,
    hashes: Vec<String>,
}

impl NextKeys {
    pub(super) fn hashes(&self) -> &[String] {
        &self.hashes
    }

    // Writes the generated private key. Must come before the log is written: a published hash
    // without its key makes the DID unchangeable.
    pub(super) fn save(&self) -> Result<(), NextKeyError> {
        let Some((key, path)) = &self.generated else {
            return Ok(());
        };
        write_new_private_key_eddsa(key, path).map_err(|source| NextKeyError::WriteKey {
            path: path.clone(),
            source,
        })?;
        debug!("wrote the next private key to {}", path.display());
        Ok(())
    }

    pub(super) fn print_summary(&self) {
        if self.hashes.is_empty() {
            return;
        }
        for hash in &self.hashes {
            println!("Next key hash: {hash}");
        }
        if let Some((_, path)) = &self.generated {
            println!("Saved next private key: {}", path.display());
        }
        println!(
            "Keep the next private key safe, apart from the key store. Without it, this DID can neither be changed nor deactivated."
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{read_private_key_eddsa, write_public_key_eddsa};

    fn write_public_key(path: &Path) -> String {
        let (_, public_key) = generate_eddsa_key_pair();
        write_public_key_eddsa(&public_key, path).unwrap();
        ed25519_verifying_key_to_multikey(public_key.as_bytes())
    }

    #[test]
    fn generated_and_given_keys_are_combined() {
        let directory = tempfile::tempdir().unwrap();
        let spare_path = directory.path().join("spare.pem");
        let spare_multikey = write_public_key(&spare_path);
        let key_out = directory.path().join("next.pem");
        let args = NextKeyArgs {
            key_out: Some(key_out.clone()),
            public_keys: vec![spare_path],
        };

        let next_keys = args.prepare(&[], None).unwrap();
        assert!(!key_out.exists(), "nothing is written before save()");
        next_keys.save().unwrap();

        let saved = read_private_key_eddsa(&key_out).unwrap();
        let saved_multikey = ed25519_verifying_key_to_multikey(saved.verifying_key().as_bytes());
        assert_eq!(
            next_keys.hashes(),
            [
                derive_key_hash(&spare_multikey),
                derive_key_hash(&saved_multikey)
            ]
        );
    }

    #[test]
    fn used_or_repeated_public_key_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("next.pem");
        let multikey = write_public_key(&path);

        let once = NextKeyArgs {
            key_out: None,
            public_keys: vec![path.clone()],
        };
        assert!(once.prepare(&[], None).is_ok());
        assert!(matches!(
            once.prepare(&[multikey], None),
            Err(NextKeyError::NotNew { .. })
        ));

        let twice = NextKeyArgs {
            key_out: None,
            public_keys: vec![path.clone(), path],
        };
        assert!(matches!(
            twice.prepare(&[], None),
            Err(NextKeyError::NotNew { .. })
        ));
    }

    #[test]
    fn private_key_is_not_taken_for_a_public_key() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("private.pem");
        write_new_private_key_eddsa(&generate_eddsa_key_pair().0, &path).unwrap();
        let args = NextKeyArgs {
            key_out: None,
            public_keys: vec![path],
        };
        assert!(matches!(
            args.prepare(&[], None),
            Err(NextKeyError::PublicKey { .. })
        ));
    }

    #[test]
    fn key_file_must_be_new_and_differ_from_the_log() {
        let directory = tempfile::tempdir().unwrap();
        let args = |name: &str| NextKeyArgs {
            key_out: Some(directory.path().join(name)),
            public_keys: vec![],
        };
        fs::create_dir(directory.path().join("sub")).unwrap();
        let log_out = directory.path().join("sub/../did.jsonl");
        assert!(args("next.pem").prepare(&[], Some(&log_out)).is_ok());
        assert!(matches!(
            args("did.jsonl").prepare(&[], Some(&log_out)),
            Err(NextKeyError::SameFileAsLog { .. })
        ));
        assert!(matches!(
            args("not-mounted/next.pem").prepare(&[], None),
            Err(NextKeyError::Output(_))
        ));
        fs::write(directory.path().join("next.pem"), "an older key").unwrap();
        assert!(matches!(
            args("next.pem").prepare(&[], None),
            Err(NextKeyError::FileExists { .. })
        ));
    }
}
