use std::path::PathBuf;

use tracing::debug;

use crate::cmd::file::{self, OutputError};
use crate::cmd::warn_about_unfinished_versions;
use crate::keystore::{DIDTarget, KeyRole, KeyStore, KeyStoreError};

#[derive(Debug, thiserror::Error)]
pub enum ExportError {
    #[error(transparent)]
    Output(#[from] OutputError),
    #[error(transparent)]
    KeyStore(#[from] KeyStoreError),
}

pub fn cmd_list(store: &KeyStore) -> Result<(), KeyStoreError> {
    let entries = store.list()?;
    debug!("found {} entries in key store", entries.len());
    for entry in entries {
        println!("{}  {}", entry.hash, entry.did);
    }
    Ok(())
}

pub fn cmd_versions(store: &KeyStore, target: &DIDTarget) -> Result<(), KeyStoreError> {
    let entry = store.lookup_target(target)?;
    let versions = entry.all_versions()?;
    warn_about_unfinished_versions(&entry.unfinished_versions()?);
    debug!(
        "entry {} has {} version(s) on disk",
        entry.hash(),
        versions.len()
    );
    let mut prev: Option<Vec<String>> = None;
    for v in versions {
        let mut pems = Vec::with_capacity(KeyRole::ALL.len());
        for role in KeyRole::ALL {
            pems.push(entry.public_key_pem(role, Some(v))?);
        }
        let tag = match &prev {
            None => "initial".to_string(),
            Some(prev_pems) => {
                let mut changed = Vec::with_capacity(KeyRole::ALL.len());
                for (i, role) in KeyRole::ALL.iter().enumerate() {
                    if prev_pems[i] != pems[i] {
                        changed.push(role.to_string());
                    }
                }
                if changed.is_empty() {
                    "(unchanged)".to_string()
                } else {
                    changed.join(" ")
                }
            }
        };
        println!("{v}  {tag}");
        prev = Some(pems);
    }
    Ok(())
}

pub fn cmd_show(
    store: &KeyStore,
    target: &DIDTarget,
    role: Option<KeyRole>,
    version: Option<u32>,
) -> Result<(), KeyStoreError> {
    let entry = store.lookup_target(target)?;
    if version.is_none() {
        warn_about_unfinished_versions(&entry.newer_unfinished_versions()?);
    }
    match role {
        Some(key_role) => {
            debug!(
                "showing {} public key (version: {})",
                key_role,
                version.map_or("latest".to_string(), |v| v.to_string())
            );
            let pem = entry.public_key_pem(key_role, version)?;
            println!("{}", pem.trim());
        }
        None => {
            debug!(
                "showing all public keys (version: {})",
                version.map_or("latest".to_string(), |v| v.to_string())
            );
            for key_role in KeyRole::ALL {
                let pem = entry.public_key_pem(key_role, version)?;
                println!("# {key_role}");
                println!("{}", pem.trim());
                println!();
            }
        }
    }
    Ok(())
}

pub fn cmd_export(
    store: &KeyStore,
    target: &DIDTarget,
    role: KeyRole,
    out: PathBuf,
    private: bool,
    version: Option<u32>,
    force: bool,
) -> Result<(), ExportError> {
    let entry = store.lookup_target(target)?;
    file::check_output(&out, force)?;
    if version.is_none() {
        warn_about_unfinished_versions(&entry.newer_unfinished_versions()?);
    }
    let visibility = if private { "private" } else { "public" };
    debug!("exporting {} {} key to {}", role, visibility, out.display());
    if private {
        entry.export_private_key(role, version, &out)?;
    } else {
        entry.export_public_key(role, version, &out)?;
    }
    debug!("exported to {}", out.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::str::FromStr;

    use super::*;
    use crate::crypto::{read_private_key_ecdsa, read_public_key_ecdsa};
    use crate::keystore::StagedKeys;
    use swiyu_core::did::DID;
    use tempfile::TempDir;

    fn store_with_entry() -> (TempDir, KeyStore, DIDTarget) {
        let directory = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(&directory.path().join("keys")).unwrap();
        let did =
            DID::from_str("did:webvh:QmAbc123xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:example.com")
                .unwrap();
        store.commit(StagedKeys::generate(), &did).unwrap();
        (directory, store, DIDTarget::Did(did))
    }

    #[test]
    fn exported_private_and_public_key_belong_together() {
        let (directory, store, target) = store_with_entry();
        let private_path = directory.path().join("private.pem");
        let public_path = directory.path().join("public.pem");

        let role = KeyRole::Assertion;
        cmd_export(
            &store,
            &target,
            role,
            private_path.clone(),
            true,
            None,
            false,
        )
        .unwrap();
        cmd_export(
            &store,
            &target,
            role,
            public_path.clone(),
            false,
            None,
            false,
        )
        .unwrap();

        assert!(
            !fs::read_to_string(&public_path)
                .unwrap()
                .contains("PRIVATE")
        );
        let private_key = read_private_key_ecdsa(&private_path).unwrap();
        let public_key = read_public_key_ecdsa(&public_path).unwrap();
        assert_eq!(*private_key.verifying_key(), public_key);
    }

    #[test]
    fn exporting_an_unknown_version_fails_without_writing_a_file() {
        let (directory, store, target) = store_with_entry();
        let out = directory.path().join("key.pem");
        for private in [true, false] {
            let role = KeyRole::Authorized;
            let result = cmd_export(&store, &target, role, out.clone(), private, Some(7), false);
            assert!(matches!(
                result,
                Err(ExportError::KeyStore(KeyStoreError::NotFound(_)))
            ));
            assert!(!out.exists());
        }
    }

    #[test]
    fn export_overwrites_an_existing_file_only_with_force() {
        let (directory, store, target) = store_with_entry();
        let role = KeyRole::Assertion;
        for private in [true, false] {
            let out = directory.path().join(format!("existing-{private}.pem"));
            fs::write(&out, "another key").unwrap();

            let result = cmd_export(&store, &target, role, out.clone(), private, None, false);
            assert!(matches!(
                result,
                Err(ExportError::Output(OutputError::FileExists { .. }))
            ));
            assert_eq!(fs::read_to_string(&out).unwrap(), "another key");

            cmd_export(&store, &target, role, out.clone(), private, None, true).unwrap();
            assert!(fs::read_to_string(&out).unwrap().contains("KEY-----"));
        }
    }

    #[test]
    fn unknown_target_is_not_found() {
        let (_directory, store, _) = store_with_entry();
        let unknown = DIDTarget::Hash("0123456789ab".into());
        assert!(matches!(
            cmd_versions(&store, &unknown),
            Err(KeyStoreError::NotFound(_))
        ));
        assert!(matches!(
            cmd_show(&store, &unknown, None, None),
            Err(KeyStoreError::NotFound(_))
        ));
    }
}
