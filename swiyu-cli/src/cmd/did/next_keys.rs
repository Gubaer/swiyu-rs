// The keys a DID commits to for its next log entry (key pre-rotation).

use std::fs;
use std::io;
use std::path::{self, Path, PathBuf};

use ed25519_dalek::{SigningKey as Ed25519SigningKey, VerifyingKey as Ed25519VerifyingKey};
use tracing::debug;

use swiyu_core::diddoc::PublicKeyMultibase;
use swiyu_core::didlog::derive_key_hash;

use crate::cmd::file::{self, OutputError};
use crate::crypto::{
    CryptoError, generate_eddsa_key_pair, read_public_key_eddsa, write_new_private_key_eddsa,
};

#[derive(Debug, Default)]
pub struct NextKeyArgs {
    // For each file, generate a next key and write its private key there.
    pub key_outs: Vec<PathBuf>,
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
    #[error("--next-key-out: the file '{}' is given twice; every next key needs its own file", path.display())]
    FileGivenTwice { path: PathBuf },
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
        self.key_outs.is_empty() && self.public_keys.is_empty()
    }

    // Reads and generates the keys without writing anything. `used_multikeys` are the authorized
    // keys the DID has had so far, including the one the new entry announces. `log_out` is the file
    // the DID log goes to.
    pub(super) fn prepare(
        &self,
        used_multikeys: &[String],
        log_out: Option<&Path>,
    ) -> Result<NextKeys, NextKeyError> {
        let mut public_keys: Vec<Ed25519VerifyingKey> = Vec::new();
        for path in &self.public_keys {
            let key = read_public_key_eddsa(path).map_err(|source| NextKeyError::PublicKey {
                path: path.clone(),
                source,
            })?;
            let multikey = PublicKeyMultibase::from(&key).to_string();
            if used_multikeys.contains(&multikey) || public_keys.contains(&key) {
                return Err(NextKeyError::NotNew { path: path.clone() });
            }
            public_keys.push(key);
        }

        let mut generated: Vec<(Ed25519SigningKey, PathBuf)> = Vec::new();
        for path in &self.key_outs {
            if path.exists() {
                return Err(NextKeyError::FileExists { path: path.clone() });
            }
            file::check_output(path, false).map_err(NextKeyError::Output)?;
            if log_out.is_some_and(|log_out| is_same_new_file(path, log_out)) {
                return Err(NextKeyError::SameFileAsLog { path: path.clone() });
            }
            for (_, other_path) in &generated {
                if is_same_new_file(path, other_path) {
                    return Err(NextKeyError::FileGivenTwice { path: path.clone() });
                }
            }
            debug!("generating the next Ed25519 key pair");
            let (key, public_key) = generate_eddsa_key_pair();
            public_keys.push(public_key);
            generated.push((key, path.clone()));
        }

        Ok(NextKeys {
            generated,
            public_keys,
            saved: Vec::new(),
        })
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
    generated: Vec<(Ed25519SigningKey, PathBuf)>,
    public_keys: Vec<Ed25519VerifyingKey>,
    // The files `save` wrote.
    saved: Vec<PathBuf>,
}

impl NextKeys {
    pub(super) fn public_keys(&self) -> &[Ed25519VerifyingKey] {
        &self.public_keys
    }

    fn hashes(&self) -> Vec<String> {
        let mut hashes = Vec::new();
        for key in &self.public_keys {
            let multikey = PublicKeyMultibase::from(key).to_string();
            hashes.push(derive_key_hash(&multikey));
        }
        hashes
    }

    // Writes the generated private keys. Must come before the log is written: a published hash
    // without its key makes the DID unchangeable.
    pub(super) fn save(&mut self) -> Result<(), NextKeyError> {
        for (key, path) in &self.generated {
            write_new_private_key_eddsa(key, path).map_err(|source| NextKeyError::WriteKey {
                path: path.clone(),
                source,
            })?;
            debug!("wrote a next private key to {}", path.display());
            self.saved.push(path.clone());
        }
        Ok(())
    }

    // For a command that fails before it writes the log. The user has to delete the files, because
    // another attempt does not overwrite them.
    pub(super) fn report_unused(&self) {
        for path in &self.saved {
            eprintln!(
                "note: no DID log was written, so the next private key in '{}' is not needed; delete this file before you try again",
                path.display()
            );
        }
    }

    pub(super) fn print_summary(&self) {
        if self.public_keys.is_empty() {
            return;
        }
        for hash in self.hashes() {
            println!("Next key hash: {hash}");
        }
        for (_, path) in &self.generated {
            println!("Saved next private key: {}", path.display());
        }
        println!(
            "Keep every next private key safe, apart from the key store. If all of them are lost, this DID can neither be changed nor deactivated."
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
        PublicKeyMultibase::from(&public_key).to_string()
    }

    #[test]
    fn generated_and_given_keys_are_combined() {
        let directory = tempfile::tempdir().unwrap();
        let spare_path = directory.path().join("spare.pem");
        let spare_multikey = write_public_key(&spare_path);
        let key_outs = vec![
            directory.path().join("next-a.pem"),
            directory.path().join("next-b.pem"),
        ];
        let args = NextKeyArgs {
            key_outs: key_outs.clone(),
            public_keys: vec![spare_path],
        };

        let mut next_keys = args.prepare(&[], None).unwrap();
        for key_out in &key_outs {
            assert!(!key_out.exists(), "nothing is written before save()");
        }
        next_keys.save().unwrap();

        let mut expected = vec![derive_key_hash(&spare_multikey)];
        for key_out in &key_outs {
            let saved = read_private_key_eddsa(key_out).unwrap();
            let multikey = PublicKeyMultibase::from(&saved.verifying_key()).to_string();
            expected.push(derive_key_hash(&multikey));
        }
        assert_eq!(next_keys.hashes(), expected);
        assert_ne!(expected[1], expected[2]);
    }

    #[test]
    fn used_or_repeated_public_key_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("next.pem");
        let multikey = write_public_key(&path);

        let once = NextKeyArgs {
            key_outs: vec![],
            public_keys: vec![path.clone()],
        };
        assert!(once.prepare(&[], None).is_ok());
        assert!(matches!(
            once.prepare(&[multikey], None),
            Err(NextKeyError::NotNew { .. })
        ));

        let twice = NextKeyArgs {
            key_outs: vec![],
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
            key_outs: vec![],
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
            key_outs: vec![directory.path().join(name)],
            public_keys: vec![],
        };
        fs::create_dir(directory.path().join("sub")).unwrap();
        let log_out = directory.path().join("sub/../did.jsonl");
        assert!(args("next.pem").prepare(&[], Some(&log_out)).is_ok());
        assert!(matches!(
            args("did.jsonl").prepare(&[], Some(&log_out)),
            Err(NextKeyError::SameFileAsLog { .. })
        ));
        let same_file_twice = NextKeyArgs {
            key_outs: vec![
                directory.path().join("next.pem"),
                directory.path().join("sub/../next.pem"),
            ],
            public_keys: vec![],
        };
        assert!(matches!(
            same_file_twice.prepare(&[], None),
            Err(NextKeyError::FileGivenTwice { .. })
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
