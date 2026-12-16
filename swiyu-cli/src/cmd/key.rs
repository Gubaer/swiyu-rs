use std::error::Error;
use std::path::PathBuf;

use tracing::debug;

use crate::keystore::{DIDTarget, KeyRole, KeyStore};

pub fn cmd_list(store: &KeyStore) -> Result<(), Box<dyn Error>> {
    let entries = store.list()?;
    debug!("found {} entries in key store", entries.len());
    for entry in entries {
        println!("{}  {}", entry.hash, entry.did);
    }
    Ok(())
}

pub fn cmd_versions(store: &KeyStore, target: &DIDTarget) -> Result<(), Box<dyn Error>> {
    let entry = store.lookup_target(target)?;
    let versions = entry.all_versions()?;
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
) -> Result<(), Box<dyn Error>> {
    let entry = store.lookup_target(target)?;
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
) -> Result<(), Box<dyn Error>> {
    let entry = store.lookup_target(target)?;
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
