use std::path::PathBuf;

use serde_json::Value;
use tracing::debug;

use swiyu_core::did::DID;
use swiyu_core::diddoc::public_keys::ed25519_verifying_key_to_multikey;
use swiyu_core::didlog::entry_edits::{append_proof, set_version_id, strip_proof_slot};
use swiyu_core::didlog::scid::{derive_entry_hash, derive_scid};
use swiyu_core::didlog::{DIDLogEntry, LogEntryFormat};
use swiyu_core::proof::{Cryptosuite, DataIntegrityProof, ProofConfig, ProofPurpose};

use swiyu_registries::identifier::{Allocation, IdentifierEntry};

use crate::crypto::{CryptoError, generate_ecdsa_key_pair, generate_eddsa_key_pair};
use crate::keystore::{KeyStore, KeyStoreError, StagedKeys};

pub struct CreateArgs {
    pub url: Option<String>,
    pub swiyu: bool,
    pub partner_id: Option<String>,
    pub registry_url: Option<String>,
    /// Use this identifier entry instead of the oldest `NOT_INITIALIZED` one.
    pub entry_id: Option<String>,
    /// Create a new identifier entry instead of using an existing one.
    pub allocate: bool,
    pub no_publish: bool,
    pub format: LogEntryFormat,
    pub out: PathBuf,
    pub authorized_key: Option<PathBuf>,
    pub authentication_key: Option<PathBuf>,
    pub assertion_key: Option<PathBuf>,
}

#[derive(Debug, thiserror::Error)]
pub enum CreateError {
    #[error("{0}")]
    Url(String),
    #[error("--authorized-key: {0}")]
    AuthorizedKey(CryptoError),
    #[error("--authentication-key: {0}")]
    AuthenticationKey(CryptoError),
    #[error("--assertion-key: {0}")]
    AssertionKey(CryptoError),
    #[error("--authentication-key and --assertion-key must differ")]
    IdenticalKeys,
    #[error("neither URL nor SWIYU mode set")]
    NoUrlSource,
    #[error("URL and SWIYU mode are mutually exclusive")]
    AmbiguousUrlSource,
    #[error(transparent)]
    RegistryArgs(#[from] crate::cmd::RegistryArgsError),
    #[error("--no-publish requires SWIYU mode")]
    NoPublishWithoutSwiyu,
    #[error("--entry-id and --allocate are mutually exclusive")]
    EntryIdWithAllocate,
    #[error(
        "no NOT_INITIALIZED identifier entry: every entry of this business partner already holds a DID; \
         pass --allocate to create a new one (it counts against your DID quota)"
    )]
    NoUninitializedIdentifierEntry,
    #[error("identifier entry {0} not found for this business partner")]
    IdentifierEntryNotFound(String),
    #[error(
        "identifier entry {id} is {status}{}, not NOT_INITIALIZED",
        holds_did(did)
    )]
    IdentifierEntryInUse {
        id: String,
        status: String,
        did: Option<String>,
    },
    #[error(
        "DID created and saved locally, but registry upload failed: {source} — retry manually with the file at {path}"
    )]
    PublishFailed {
        #[source]
        source: crate::swiyu::SwiyuError,
        path: PathBuf,
    },
    #[error("cannot write '{0}': {1}")]
    WriteLog(PathBuf, std::io::Error),
    #[error(transparent)]
    KeyStore(#[from] KeyStoreError),
    #[error(transparent)]
    Did(#[from] swiyu_core::did::DIDError),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Swiyu(#[from] crate::swiyu::SwiyuError),
}

fn holds_did(did: &Option<String>) -> String {
    match did {
        Some(did) => format!(" (holds {did})"),
        None => String::new(),
    }
}

pub fn cmd_create(store: &KeyStore, args: CreateArgs) -> Result<(), CreateError> {
    if args.no_publish && !args.swiyu {
        return Err(CreateError::NoPublishWithoutSwiyu);
    }
    if args.entry_id.is_some() && args.allocate {
        return Err(CreateError::EntryIdWithAllocate);
    }

    // --- resolve URL (and, in SWIYU mode, the registry-assigned identifier) ---
    let (url, allocation) = match (&args.url, args.swiyu) {
        (Some(_), true) => return Err(CreateError::AmbiguousUrlSource),
        (None, false) => return Err(CreateError::NoUrlSource),
        (None, true) => {
            let (partner_id, registry_url) = crate::cmd::require_registry_credentials(
                args.partner_id.clone(),
                args.registry_url.clone(),
                "",
            )?;
            let allocation = obtain_identifier_entry(&args, partner_id, registry_url)?;
            debug!(
                "using identifier entry {} at {}",
                allocation.identifier, allocation.url
            );
            (allocation.url.clone(), Some(allocation))
        }
        (Some(u), false) => (u.clone(), None),
    };

    let (domain, path) = url_to_did_components(&url)?;
    debug!("parsed URL: domain='{}', path={:?}", domain, path);

    // --- assemble key pairs ---
    let staged = prepare_keys(&args)?;
    let authorized_multikey = ed25519_verifying_key_to_multikey(staged.authorized_key_bytes());
    debug!("authorized multikey: {}", authorized_multikey);

    // --- placeholder DID (scid = None → displays as {SCID}) ---
    let did_placeholder = build_did(&args.format, None, &domain, path.as_deref())?;
    let did_placeholder_str = did_placeholder.to_string();
    debug!("DID placeholder: {}", did_placeholder_str);

    // --- genesis log entry (with {SCID} placeholders, no proof slot yet) ---
    let now = now_iso8601();
    let entry_template = DIDLogEntry::new_genesis(
        &args.format,
        &authorized_multikey,
        &did_placeholder_str,
        &staged.authentication_key_coords(),
        &staged.assertion_key_coords(),
        &now,
    );

    // Strip the proof slot before hashing; the SCID and entryHash are computed
    // over the 4-element preliminary entry per did:tdw 0.3.
    let mut prelim = Value::from(entry_template);
    strip_proof_slot(&mut prelim, &args.format);

    // --- derive SCID ---
    let scid = derive_scid(&prelim);
    debug!("derived SCID: {}", scid);

    // Substitute {SCID} → scid throughout. After this the versionId field is the
    // bare SCID (no "1-" prefix), which is exactly the input shape the spec wants
    // for the genesis entryHash.
    let prelim_str = serde_json::to_string(&prelim)?;
    let with_scid_str = prelim_str.replace("{SCID}", &scid);
    let mut entry_value: Value = serde_json::from_str(&with_scid_str)?;

    // --- derive entryHash, build final versionId ---
    let entry_hash = derive_entry_hash(&entry_value);
    debug!("derived entryHash: {}", entry_hash);
    let version_id = format!("1-{entry_hash}");
    set_version_id(&mut entry_value, &version_id, &args.format);

    // --- real DID ---
    let real_did = build_did(&args.format, Some(scid.clone()), &domain, path.as_deref())?;
    let real_did_str = real_did.to_string();
    debug!("DID: {}", real_did_str);

    // --- data integrity proof ---
    // What is signed follows the DID Toolbox (Java): for did:tdw 0.3 only the
    // DID document (entry[3]["value"]), with the versionId as challenge; for
    // did:webvh 1.0 the whole entry without its proof, and no challenge.
    let (document_for_hash, proof_purpose, challenge) = match args.format {
        LogEntryFormat::TDW03 => (
            entry_value[3]["value"].clone(),
            ProofPurpose::Authentication,
            Some(version_id.clone()),
        ),
        LogEntryFormat::WebVH10 => (entry_value.clone(), ProofPurpose::AssertionMethod, None),
    };
    let proof_config = ProofConfig {
        cryptosuite: Cryptosuite::EddsaJcs2022,
        verification_method: format!("did:key:{authorized_multikey}#{authorized_multikey}"),
        proof_purpose,
        challenge,
        created: now.clone(),
    };
    let proof = Value::from(DataIntegrityProof::sign(
        staged.authorized_signing(),
        &document_for_hash,
        proof_config,
    ));
    append_proof(&mut entry_value, proof, &args.format);

    // --- write DID log ---
    let line = serde_json::to_string(&entry_value)? + "\n";
    std::fs::write(&args.out, &line).map_err(|e| CreateError::WriteLog(args.out.clone(), e))?;
    debug!("wrote DID log to {}", args.out.display());

    // --- commit keys to key store ---
    let entry = store.commit(staged, &real_did)?;
    debug!("committed keys to key store (hash: {})", entry.hash());

    // --- publish to registry (SWIYU mode only, unless --no-publish) ---
    let published_url = if let Some(allocation) = &allocation
        && !args.no_publish
    {
        let partner_id = args
            .partner_id
            .as_deref()
            .expect("partner-id checked above");
        let registry_url = args
            .registry_url
            .as_deref()
            .expect("registry-url checked above");
        debug!("publishing DID log entry to registry");
        crate::swiyu::publish_entry(
            registry_url,
            partner_id,
            &allocation.identifier,
            line.trim_end(),
        )
        .map_err(|source| CreateError::PublishFailed {
            source,
            path: args.out.clone(),
        })?;
        debug!("published to {}", allocation.url);
        Some(allocation.url.as_str())
    } else {
        None
    };

    // --- report ---
    println!("Generated DID: {real_did_str}");
    println!("Saved DID log entry: {}", args.out.display());
    println!("Keystore hash: {}", entry.hash());
    if let Some(url) = published_url {
        println!("Published to registry: {url}");
    }

    Ok(())
}

// --- helpers ---

/// Creates a new identifier entry with `--allocate`; otherwise picks an
/// existing one, because every new entry is charged against the business
/// partner's DID quota while the registry already creates one on registration.
fn obtain_identifier_entry(
    args: &CreateArgs,
    partner_id: String,
    registry_url: String,
) -> Result<Allocation, CreateError> {
    if args.allocate {
        debug!("allocating a new identifier entry via the SWIYU identifier registry");
        return Ok(crate::swiyu::allocate_did_url(partner_id, registry_url)?);
    }
    debug!("listing identifier entries via the SWIYU identifier registry");
    let entries = crate::swiyu::list_identifier_entries(&partner_id, &registry_url)?;
    choose_identifier_entry(entries, args.entry_id.as_deref())
}

/// Returns the entry named by `entry_id`, or else the oldest `NOT_INITIALIZED` entry.
fn choose_identifier_entry(
    entries: Vec<IdentifierEntry>,
    entry_id: Option<&str>,
) -> Result<Allocation, CreateError> {
    let chosen = match entry_id {
        Some(entry_id) => {
            let Some(entry) = entries.into_iter().find(|entry| entry.id == entry_id) else {
                return Err(CreateError::IdentifierEntryNotFound(entry_id.to_string()));
            };
            if !entry.is_not_initialized() {
                return Err(CreateError::IdentifierEntryInUse {
                    id: entry.id,
                    status: entry.status,
                    did: entry.did,
                });
            }
            entry
        }
        None => {
            let mut not_initialized: Vec<IdentifierEntry> = entries
                .into_iter()
                .filter(IdentifierEntry::is_not_initialized)
                .collect();
            // ISO-8601 timestamps sort chronologically as strings; entries
            // without a timestamp go last.
            not_initialized.sort_by(|left, right| match (&left.created_at, &right.created_at) {
                (Some(left), Some(right)) => left.cmp(right),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => std::cmp::Ordering::Equal,
            });
            match not_initialized.into_iter().next() {
                Some(entry) => entry,
                None => return Err(CreateError::NoUninitializedIdentifierEntry),
            }
        }
    };
    Ok(Allocation {
        url: chosen.identifier_registry_url,
        identifier: chosen.id,
    })
}

fn url_to_did_components(url: &str) -> Result<(String, Option<String>), CreateError> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| CreateError::Url(format!("URL must use https:// scheme: {url}")))?;

    let (host, path_str) = match rest.find('/') {
        Some(pos) => (&rest[..pos], &rest[pos + 1..]),
        None => (rest, ""),
    };

    if host.is_empty() {
        return Err(CreateError::Url("URL is missing a host".into()));
    }

    // Percent-encode port separator so it survives the DID colon-separator syntax.
    let did_host = match host.find(':') {
        Some(pos) => format!("{}%3A{}", &host[..pos], &host[pos + 1..]),
        None => host.to_string(),
    };

    let mut segments: Vec<&str> = path_str.split('/').filter(|s| !s.is_empty()).collect();

    // did.jsonl is the filename, not a path segment in the DID.
    if segments.last() == Some(&"did.jsonl") {
        segments.pop();
    }

    // /.well-known/ is the implicit root path — no path component in the DID.
    let did_path = if segments.is_empty() || segments == [".well-known"] {
        None
    } else {
        Some(segments.join(":"))
    };

    Ok((did_host, did_path))
}

fn build_did(
    format: &LogEntryFormat,
    scid: Option<String>,
    domain: &str,
    path: Option<&str>,
) -> Result<DID, swiyu_core::did::DIDError> {
    match format {
        LogEntryFormat::TDW03 => {
            DID::try_new_tdw(scid, domain.to_string(), path.map(str::to_string))
        }
        LogEntryFormat::WebVH10 => {
            DID::try_new_webvh(scid, domain.to_string(), path.map(str::to_string))
        }
    }
}

fn prepare_keys(args: &CreateArgs) -> Result<StagedKeys, CreateError> {
    // Authorized key (Ed25519)
    let authorized_signing = match &args.authorized_key {
        Some(path) => {
            debug!("importing authorized Ed25519 key from {}", path.display());
            let key =
                crate::crypto::read_private_key_eddsa(path).map_err(CreateError::AuthorizedKey)?;
            debug!("derived authorized public key");
            key
        }
        None => {
            debug!("generating authorized Ed25519 key pair");
            generate_eddsa_key_pair().0
        }
    };

    // Authentication key (P-256)
    let authentication_signing = match &args.authentication_key {
        Some(path) => {
            debug!("importing authentication P-256 key from {}", path.display());
            let key = crate::crypto::read_private_key_ecdsa(path)
                .map_err(CreateError::AuthenticationKey)?;
            debug!("derived authentication public key");
            key
        }
        None => {
            debug!("generating authentication P-256 key pair");
            generate_ecdsa_key_pair().0
        }
    };

    // Assertion key (P-256)
    let assertion_signing = match &args.assertion_key {
        Some(path) => {
            debug!("importing assertion P-256 key from {}", path.display());
            let key =
                crate::crypto::read_private_key_ecdsa(path).map_err(CreateError::AssertionKey)?;
            debug!("derived assertion public key");
            key
        }
        None => {
            debug!("generating assertion P-256 key pair");
            generate_ecdsa_key_pair().0
        }
    };

    // authentication and assertion must be different keys
    if args.authentication_key.is_some()
        && args.assertion_key.is_some()
        && authentication_signing.verifying_key() == assertion_signing.verifying_key()
    {
        return Err(CreateError::IdenticalKeys);
    }

    Ok(StagedKeys::from_parts(
        authorized_signing,
        authentication_signing,
        assertion_signing,
    ))
}

fn now_iso8601() -> String {
    // Backdate by a few seconds so a small client/server clock skew doesn't push
    // versionTime past the registry's "now" (the SWIYU registry rejects entries
    // whose versionTime is not strictly in the past).
    (chrono::Utc::now() - chrono::Duration::seconds(5))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: &str, status: &str, created_at: Option<&str>) -> IdentifierEntry {
        IdentifierEntry {
            id: id.to_string(),
            status: status.to_string(),
            did: None,
            description: None,
            identifier_registry_url: format!("https://identifier-reg.example/api/v1/did/{id}"),
            created_at: created_at.map(str::to_string),
        }
    }

    #[test]
    fn webvh_create_produces_a_swiss_profile_log_that_verifies() {
        use std::str::FromStr;
        use swiyu_core::diddoc::SWISS_PROFILE_ANCHOR;
        use swiyu_core::didlog::DIDLog;
        use swiyu_core::didlog::verify::verify_log;

        let directory = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(&directory.path().join("keys")).unwrap();
        let log_path = directory.path().join("did.jsonl");
        cmd_create(
            &store,
            CreateArgs {
                url: Some(
                    "https://identifier-reg.example/api/v1/did/2b8e9049-1505-49a7-bcc1-a2bc73a987b8"
                        .into(),
                ),
                swiyu: false,
                partner_id: None,
                registry_url: None,
                entry_id: None,
                allocate: false,
                no_publish: false,
                format: LogEntryFormat::WebVH10,
                out: log_path.clone(),
                authorized_key: None,
                authentication_key: None,
                assertion_key: None,
            },
        )
        .unwrap();

        let text = std::fs::read_to_string(&log_path).unwrap();
        let entry: Value = serde_json::from_str(text.trim()).unwrap();
        assert!(entry["state"].get("value").is_none());
        assert!(entry["state"].get("@context").is_none());
        assert_eq!(entry["state"]["profile_version"], SWISS_PROFILE_ANCHOR);
        assert_eq!(entry["parameters"]["portable"], Value::Bool(false));
        assert!(entry["proof"][0].get("challenge").is_none());

        let did = DID::from_str(entry["state"]["id"].as_str().unwrap()).unwrap();
        let log = DIDLog::try_from_jsonl(&text).unwrap();
        verify_log(&log, &did).expect("a log created by didtool verifies");
    }

    #[test]
    fn oldest_not_initialized_entry_is_chosen() {
        let entries = vec![
            entry("newer", "NOT_INITIALIZED", Some("2026-11-02T10:00:00Z")),
            entry("used", "INITIALIZED", Some("2026-10-01T10:00:00Z")),
            entry("older", "NOT_INITIALIZED", Some("2026-11-01T10:00:00Z")),
            entry("undated", "NOT_INITIALIZED", None),
        ];
        let allocation = choose_identifier_entry(entries, None).unwrap();
        assert_eq!(allocation.identifier, "older");
        assert_eq!(
            allocation.url,
            "https://identifier-reg.example/api/v1/did/older"
        );
    }

    #[test]
    fn no_not_initialized_entry_is_an_error() {
        let entries = vec![entry("used", "INITIALIZED", None)];
        assert!(matches!(
            choose_identifier_entry(entries, None),
            Err(CreateError::NoUninitializedIdentifierEntry)
        ));
    }

    #[test]
    fn named_not_initialized_entry_is_chosen() {
        let entries = vec![
            entry("first", "NOT_INITIALIZED", Some("2026-11-01T10:00:00Z")),
            entry("second", "NOT_INITIALIZED", Some("2026-11-02T10:00:00Z")),
        ];
        let allocation = choose_identifier_entry(entries, Some("second")).unwrap();
        assert_eq!(allocation.identifier, "second");
    }

    #[test]
    fn named_entry_in_use_is_an_error() {
        let mut used = entry("used", "INITIALIZED", None);
        used.did = Some("did:webvh:abc".to_string());
        let error = choose_identifier_entry(vec![used], Some("used")).unwrap_err();
        assert_eq!(
            error.to_string(),
            "identifier entry used is INITIALIZED (holds did:webvh:abc), not NOT_INITIALIZED"
        );
    }

    #[test]
    fn unknown_named_entry_is_an_error() {
        let entries = vec![entry("first", "NOT_INITIALIZED", None)];
        assert!(matches!(
            choose_identifier_entry(entries, Some("missing")),
            Err(CreateError::IdentifierEntryNotFound(_))
        ));
    }
}
