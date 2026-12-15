use std::path::PathBuf;
use std::str::FromStr;

use serde_json::Value;
use tracing::debug;

use swiyu_core::did::{DID, DIDError};
use swiyu_core::diddoc::public_keys::ed25519_verifying_key_to_multikey;
use swiyu_core::diddoc::{DIDDoc, VerificationMethodOrRef};
use swiyu_core::didlog::DIDLogEntry;
use swiyu_core::didlog::entry_edits::finish_update_entry;

use crate::cmd::didlog::{LoadedLog, LogError, load_log};
use crate::crypto::{
    CryptoError, generate_ecdsa_key_pair, generate_eddsa_key_pair, read_private_key_ecdsa,
    read_private_key_eddsa,
};
use crate::keystore::{KeyRole, KeyStore, KeyStoreEntry, KeyStoreError, StagedKeys};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RotateRole {
    Authorized,
    Authentication,
    Assertion,
    All,
}

pub struct RotateArgs {
    pub did: Option<String>,
    pub input: Option<PathBuf>,
    pub rotate: Vec<RotateRole>,
    pub authorized_key: Option<PathBuf>,
    pub authentication_key: Option<PathBuf>,
    pub assertion_key: Option<PathBuf>,
    pub out: Option<PathBuf>,
    pub force: bool,
    pub no_publish: bool,
    pub partner_id: Option<String>,
    pub registry_url: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum RotateError {
    #[error("nothing to update — pass at least one --role <role> or --<role>-key flag")]
    NoChange,
    #[error("--role {role} and --{role}-key are mutually exclusive")]
    ConflictingRotation { role: &'static str },
    #[error(transparent)]
    WriteLog(#[from] crate::cmd::file::WriteLogError),
    #[error("DID log is empty — nothing to update against")]
    EmptyLog,
    #[error("could not extract a DID from the log (the latest DID document has no id)")]
    DidNotInLog,
    #[error("cannot determine the key ids of the previous DID document: {0}")]
    PreviousKeyIds(String),
    #[error("invalid DID '{0}': {1}")]
    Did(String, DIDError),
    #[error("no key store entry for DID '{0}' — cannot sign update")]
    KeyStoreMiss(String),
    #[error("--{role}-key: {source}")]
    KeyImport {
        role: &'static str,
        #[source]
        source: CryptoError,
    },
    #[error(transparent)]
    RegistryArgs(#[from] crate::cmd::RegistryArgsError),
    #[error("cannot extract registry identifier (UUID) from DID '{0}'")]
    IdentifierExtraction(String),
    #[error(
        "DID log updated and saved locally, but registry upload failed: {source} — retry manually with the file at {}", path.display()
    )]
    PublishFailed {
        #[source]
        source: crate::swiyu::SwiyuError,
        path: PathBuf,
    },
    #[error(
        "registry upload of new DID log failed: {source} — new entry saved to fallback file {}; retry manually with this file", path.display()
    )]
    PublishFailedPending {
        #[source]
        source: crate::swiyu::SwiyuError,
        path: PathBuf,
    },
    #[error(
        "--did used without --out and --no-publish set: the new log entry would have nowhere to go (use --out to save it locally, or drop --no-publish to publish to the registry)"
    )]
    NoTarget,
    #[error(transparent)]
    KeyStore(#[from] KeyStoreError),
    #[error(transparent)]
    Load(#[from] LogError),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

pub fn cmd_rotate(store: &KeyStore, args: RotateArgs) -> Result<(), RotateError> {
    let plan = plan_rotation(&args)?;

    // With --did, the log is fetched over HTTPS and there is no local file to
    // append to. Combined with --no-publish and no --out, the new entry would
    // be discarded — reject early.
    if args.did.is_some() && args.out.is_none() && args.no_publish {
        return Err(RotateError::NoTarget);
    }

    // Check the registry settings before anything is signed or written, so a
    // missing partner ID can't leave a local log the registry never saw.
    let registry_credentials = if args.no_publish {
        None
    } else {
        Some(crate::cmd::require_registry_credentials(
            args.partner_id,
            args.registry_url,
            " (or use --no-publish)",
        )?)
    };

    // --- load existing log ---
    let loaded = load_log(store, args.did.clone(), args.input.clone())?;
    if loaded.log.entries().is_empty() {
        return Err(RotateError::EmptyLog);
    }
    let last = loaded.log.entries().last().unwrap();
    let prev_version_id = last.version_id().to_string();
    let prev_version_time = last.version_time().to_string();

    // --- resolve DID + previous key store entry ---
    let did_str = loaded.log.did().ok_or(RotateError::DidNotInLog)?;
    let did = DID::from_str(&did_str).map_err(|e| RotateError::Did(did_str.clone(), e))?;
    let publish_target = match registry_credentials {
        Some((partner_id, registry_url)) => {
            let identifier = extract_registry_identifier(&did)
                .ok_or_else(|| RotateError::IdentifierExtraction(did_str.clone()))?;
            Some((partner_id, registry_url, identifier))
        }
        None => None,
    };
    let entry = store
        .lookup(&did)?
        .ok_or_else(|| RotateError::KeyStoreMiss(did_str.clone()))?;
    let prev_version = entry.latest_version()?;
    debug!(
        "key store entry hash {} at version {}",
        entry.hash(),
        prev_version
    );

    // --- previous authorized key (used to sign the new entry) ---
    let prev_authorized = entry.load_eddsa(KeyRole::Authorized, Some(prev_version))?;
    let prev_authorized_multikey =
        ed25519_verifying_key_to_multikey(prev_authorized.verifying_key().as_bytes());

    // --- stage new key set ---
    let staged = stage_keys(&entry, prev_version, &plan)?;
    let new_authorized_multikey = ed25519_verifying_key_to_multikey(staged.authorized_key_bytes());
    let authorized_rotated = prev_authorized_multikey != new_authorized_multikey;
    debug!("authorized rotated: {}", authorized_rotated);

    // --- versionTime: max(now − 5s, prev + 1s), ISO-8601 UTC ---
    let new_version_time = compute_version_time(&prev_version_time);
    debug!("new versionTime: {}", new_version_time);

    // --- new DID document, with the rotated roles' key ids counted up ---
    let authentication = staged.authentication_key_coords();
    let assertion = staged.assertion_key_coords();
    let key_ids = rotated_key_ids(last.did_doc(), &plan)?;
    let new_did_doc = DIDDoc::new_with_key_ids(
        &did_str,
        &authentication,
        &assertion,
        &key_ids.authentication,
        &key_ids.assertion,
    );

    // --- entry: signed by the previous authorized key ---
    let new_update_key = authorized_rotated.then_some(new_authorized_multikey.as_str());
    let rotation_entry = DIDLogEntry::new_rotation(
        &prev_version_id,
        new_did_doc,
        new_update_key,
        &new_version_time,
    );
    let next_seq = loaded.log.entries().len() as u32 + 1;
    let (entry_value, new_version_id) =
        finish_update_entry(rotation_entry, next_seq, &prev_authorized);
    debug!("new versionId: {}", new_version_id);

    // --- write log (atomic-rename, --out, or skip for --did without --out) ---
    let new_line = serde_json::to_string(&entry_value)?;
    let updated_log = build_updated_log(&loaded, &new_line);
    let written_to = crate::cmd::file::write_log(
        &updated_log,
        loaded.source_path.as_deref(),
        args.out.as_deref(),
        args.force,
    )?;
    if let Some(path) = &written_to {
        debug!("wrote updated DID log to {}", path.display());
    } else {
        debug!("no local log file written; persistence relies on registry publish");
    }

    // --- commit new keys to key store ---
    let new_version = entry.add_version(staged)?;
    debug!("committed key store version {}", new_version);

    // --- publish to registry (unless --no-publish) ---
    let mut published_url: Option<String> = None;
    if let Some((partner_id, registry_url, identifier)) = &publish_target {
        debug!("publishing updated DID log to registry");
        if let Err(source) = crate::swiyu::publish_entry(
            registry_url,
            partner_id,
            identifier,
            updated_log.trim_end(),
        ) {
            return Err(match &written_to {
                Some(path) => RotateError::PublishFailed {
                    source,
                    path: path.clone(),
                },
                None => {
                    let pending = crate::cmd::file::write_pending_log(&updated_log)?;
                    RotateError::PublishFailedPending {
                        source,
                        path: pending,
                    }
                }
            });
        }
        published_url = Some(did.log_url());
        debug!("published to {}", published_url.as_deref().unwrap_or(""));
    }

    println!("Updated DID: {did_str}");
    println!("New versionId: {new_version_id}");
    if let Some(path) = &written_to {
        println!("Saved DID log: {}", path.display());
    }
    println!("Keystore hash: {}", entry.hash());
    println!("Keystore version: {new_version}");
    if let Some(url) = published_url {
        println!("Published to registry: {url}");
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// did:webvh key ids

/// Key ids (verification method fragments and JWK `kid`s) of a did:webvh
/// rotation entry.
#[derive(Debug, PartialEq)]
struct KeyIds {
    authentication: String,
    assertion: String,
}

/// A rotated role gets its previous key id with the number counted up
/// (`assert-key-01` → `assert-key-02`), so a `kid` never names two different
/// keys over the DID's history; a role that is kept keeps its id.
fn rotated_key_ids(previous_document: &Value, plan: &Plan) -> Result<KeyIds, RotateError> {
    let previous_document = DIDDoc::try_from(previous_document)
        .map_err(|error| RotateError::PreviousKeyIds(error.to_string()))?;
    let previous_authentication = first_key_id(previous_document.authentication())
        .ok_or_else(|| RotateError::PreviousKeyIds("no authentication key".into()))?;
    let previous_assertion = first_key_id(previous_document.assertion_method())
        .ok_or_else(|| RotateError::PreviousKeyIds("no assertionMethod key".into()))?;

    let authentication = match plan.authentication {
        Action::Keep => previous_authentication,
        Action::Generate | Action::Import(_) => next_key_id(&previous_authentication),
    };
    let assertion = match plan.assertion {
        Action::Keep => previous_assertion,
        Action::Generate | Action::Import(_) => next_key_id(&previous_assertion),
    };
    Ok(KeyIds {
        authentication,
        assertion,
    })
}

/// The fragment (after `#`) of the first verification method in `methods`.
fn first_key_id(methods: &[VerificationMethodOrRef]) -> Option<String> {
    let id = match methods.first()? {
        VerificationMethodOrRef::Reference(id) => id.as_str(),
        VerificationMethodOrRef::Embedded(method) => method.id(),
    };
    let (_, fragment) = id.split_once('#')?;
    Some(fragment.to_string())
}

/// Counts up the number at the end of a key id, keeping its zero padding:
/// `assert-key-01` → `assert-key-02`, `key-9` → `key-10`. An id without a
/// trailing number gets `-02`, since it was the first key of its role.
fn next_key_id(key_id: &str) -> String {
    if let Some((stem, number)) = key_id.rsplit_once('-')
        && !number.is_empty()
        && number.chars().all(|character| character.is_ascii_digit())
        && let Ok(value) = number.parse::<u64>()
    {
        let width = number.len();
        return format!("{stem}-{:0width$}", value + 1);
    }
    format!("{key_id}-02")
}

/// Extracts the trailing path segment of a DID (the SWIYU registry's `<uuid>`).
pub(super) fn extract_registry_identifier(did: &DID) -> Option<String> {
    did.path()
        .and_then(|p| p.rsplit(':').next())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

// ---------------------------------------------------------------------------
// Rotation planning

#[derive(Debug, Clone, PartialEq)]
enum Action {
    Keep,
    Generate,
    Import(PathBuf),
}

#[derive(Debug)]
struct Plan {
    authorized: Action,
    authentication: Action,
    assertion: Action,
}

fn plan_rotation(args: &RotateArgs) -> Result<Plan, RotateError> {
    let mut auth = Action::Keep;
    let mut authn = Action::Keep;
    let mut assert = Action::Keep;

    for role in &args.rotate {
        match role {
            RotateRole::Authorized => auth = Action::Generate,
            RotateRole::Authentication => authn = Action::Generate,
            RotateRole::Assertion => assert = Action::Generate,
            RotateRole::All => {
                auth = Action::Generate;
                authn = Action::Generate;
                assert = Action::Generate;
            }
        }
    }

    if let Some(path) = &args.authorized_key {
        if matches!(auth, Action::Generate) {
            return Err(RotateError::ConflictingRotation { role: "authorized" });
        }
        auth = Action::Import(path.clone());
    }
    if let Some(path) = &args.authentication_key {
        if matches!(authn, Action::Generate) {
            return Err(RotateError::ConflictingRotation {
                role: "authentication",
            });
        }
        authn = Action::Import(path.clone());
    }
    if let Some(path) = &args.assertion_key {
        if matches!(assert, Action::Generate) {
            return Err(RotateError::ConflictingRotation { role: "assertion" });
        }
        assert = Action::Import(path.clone());
    }

    if matches!(auth, Action::Keep)
        && matches!(authn, Action::Keep)
        && matches!(assert, Action::Keep)
    {
        return Err(RotateError::NoChange);
    }

    Ok(Plan {
        authorized: auth,
        authentication: authn,
        assertion: assert,
    })
}

fn stage_keys(entry: &KeyStoreEntry, version: u32, plan: &Plan) -> Result<StagedKeys, RotateError> {
    let authorized = match &plan.authorized {
        Action::Keep => entry.load_eddsa(KeyRole::Authorized, Some(version))?,
        Action::Generate => {
            debug!("generating new authorized Ed25519 key pair");
            generate_eddsa_key_pair().0
        }
        Action::Import(p) => {
            debug!("importing authorized Ed25519 key from {}", p.display());
            read_private_key_eddsa(p).map_err(|source| RotateError::KeyImport {
                role: "authorized",
                source,
            })?
        }
    };
    let authentication = match &plan.authentication {
        Action::Keep => entry.load_ecdsa(KeyRole::Authentication, Some(version))?,
        Action::Generate => {
            debug!("generating new authentication P-256 key pair");
            generate_ecdsa_key_pair().0
        }
        Action::Import(p) => {
            debug!("importing authentication P-256 key from {}", p.display());
            read_private_key_ecdsa(p).map_err(|source| RotateError::KeyImport {
                role: "authentication",
                source,
            })?
        }
    };
    let assertion = match &plan.assertion {
        Action::Keep => entry.load_ecdsa(KeyRole::Assertion, Some(version))?,
        Action::Generate => {
            debug!("generating new assertion P-256 key pair");
            generate_ecdsa_key_pair().0
        }
        Action::Import(p) => {
            debug!("importing assertion P-256 key from {}", p.display());
            read_private_key_ecdsa(p).map_err(|source| RotateError::KeyImport {
                role: "assertion",
                source,
            })?
        }
    };
    Ok(StagedKeys::from_parts(
        authorized,
        authentication,
        assertion,
    ))
}

pub(super) fn compute_version_time(prev_version_time: &str) -> String {
    // Backdate by 5 s to absorb client clock skew, but never earlier than (prev + 1 s).
    let now = chrono::Utc::now() - chrono::Duration::seconds(5);
    let prev = chrono::DateTime::parse_from_rfc3339(prev_version_time)
        .ok()
        .map(|dt| dt.with_timezone(&chrono::Utc));
    let candidate = match prev {
        Some(p) => {
            let bumped = p + chrono::Duration::seconds(1);
            if bumped > now { bumped } else { now }
        }
        None => now,
    };
    candidate.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

// ---------------------------------------------------------------------------
// Writing

pub(super) fn build_updated_log(loaded: &LoadedLog, new_line: &str) -> String {
    let mut updated = String::new();
    for line in &loaded.raw_lines {
        updated.push_str(line);
        updated.push('\n');
    }
    updated.push_str(new_line);
    if !new_line.ends_with('\n') {
        updated.push('\n');
    }
    updated
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn args_with_rotate(roles: Vec<RotateRole>) -> RotateArgs {
        RotateArgs {
            did: None,
            input: None,
            rotate: roles,
            authorized_key: None,
            authentication_key: None,
            assertion_key: None,
            out: None,
            force: false,
            no_publish: true,
            partner_id: None,
            registry_url: None,
        }
    }

    #[test]
    fn plan_rejects_nothing_to_do() {
        let args = args_with_rotate(vec![]);
        assert!(matches!(plan_rotation(&args), Err(RotateError::NoChange)));
    }

    #[test]
    fn plan_rotate_all_sets_all_three_to_generate() {
        let args = args_with_rotate(vec![RotateRole::All]);
        let plan = plan_rotation(&args).unwrap();
        assert_eq!(plan.authorized, Action::Generate);
        assert_eq!(plan.authentication, Action::Generate);
        assert_eq!(plan.assertion, Action::Generate);
    }

    #[test]
    fn plan_rotate_individual_roles() {
        let args = args_with_rotate(vec![RotateRole::Authentication, RotateRole::Assertion]);
        let plan = plan_rotation(&args).unwrap();
        assert_eq!(plan.authorized, Action::Keep);
        assert_eq!(plan.authentication, Action::Generate);
        assert_eq!(plan.assertion, Action::Generate);
    }

    #[test]
    fn plan_rejects_rotate_and_import_for_same_role() {
        let mut args = args_with_rotate(vec![RotateRole::Authorized]);
        args.authorized_key = Some(PathBuf::from("/dev/null"));
        assert!(matches!(
            plan_rotation(&args),
            Err(RotateError::ConflictingRotation { role: "authorized" })
        ));
    }

    #[test]
    fn plan_imports_when_only_role_key_supplied() {
        let mut args = args_with_rotate(vec![]);
        args.authentication_key = Some(PathBuf::from("/some/path.pem"));
        let plan = plan_rotation(&args).unwrap();
        assert_eq!(plan.authorized, Action::Keep);
        match plan.authentication {
            Action::Import(p) => assert_eq!(p, PathBuf::from("/some/path.pem")),
            other => panic!("expected Import, got {other:?}"),
        }
    }

    #[test]
    fn compute_version_time_clamps_to_after_previous() {
        // "2099-01-01T00:00:00Z" is comfortably in the future, so the clamp must take effect.
        let prev = "2099-01-01T00:00:00Z";
        let new = compute_version_time(prev);
        let new_dt = chrono::DateTime::parse_from_rfc3339(&new).unwrap();
        let prev_dt = chrono::DateTime::parse_from_rfc3339(prev).unwrap();
        assert!(new_dt > prev_dt);
    }

    #[test]
    fn next_key_id_counts_up_and_keeps_padding() {
        assert_eq!(next_key_id("assert-key-01"), "assert-key-02");
        assert_eq!(next_key_id("auth-key-09"), "auth-key-10");
        assert_eq!(next_key_id("key-9"), "key-10");
        assert_eq!(next_key_id("assert-key-099"), "assert-key-100");
    }

    #[test]
    fn next_key_id_appends_a_number_when_there_is_none() {
        assert_eq!(next_key_id("my-assert-key"), "my-assert-key-02");
        assert_eq!(next_key_id("signing"), "signing-02");
    }

    fn create_did(store: &KeyStore, log_path: &std::path::Path) {
        crate::cmd::did::cmd_create(
            store,
            crate::cmd::did::CreateArgs {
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
                out: log_path.to_path_buf(),
                authorized_key: None,
                authentication_key: None,
                assertion_key: None,
            },
        )
        .unwrap();
    }

    fn rotate_local(store: &KeyStore, log_path: &std::path::Path, roles: Vec<RotateRole>) {
        let mut args = args_with_rotate(roles);
        args.input = Some(log_path.to_path_buf());
        cmd_rotate(store, args).unwrap();
    }

    fn entry_lines(log_path: &std::path::Path) -> (String, Vec<Value>) {
        let text = std::fs::read_to_string(log_path).unwrap();
        let entries = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        (text, entries)
    }

    fn key_ids(entry: &Value) -> (String, String) {
        let fragment = |field: &str| {
            let id = entry["state"][field][0].as_str().unwrap();
            id.split_once('#').unwrap().1.to_string()
        };
        (fragment("authentication"), fragment("assertionMethod"))
    }

    #[test]
    fn webvh_rotation_counts_up_rotated_key_ids_and_verifies() {
        use swiyu_core::didlog::DIDLog;

        let directory = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(&directory.path().join("keys")).unwrap();
        let log_path = directory.path().join("did.jsonl");
        create_did(&store, &log_path);

        rotate_local(&store, &log_path, vec![RotateRole::Assertion]);
        rotate_local(&store, &log_path, vec![RotateRole::All]);

        let (text, entries) = entry_lines(&log_path);
        assert_eq!(entries.len(), 3);

        let second = &entries[1];
        assert!(second["versionId"].as_str().unwrap().starts_with("2-"));
        assert_eq!(second["parameters"], json!({}));
        assert_eq!(
            key_ids(second),
            ("auth-key-01".to_string(), "assert-key-02".to_string())
        );
        assert!(second["state"].get("value").is_none());
        assert_eq!(
            second["state"]["profile_version"],
            "swiss-profile-anchor:1.0.0"
        );
        assert!(second["proof"][0].get("challenge").is_none());
        assert_eq!(second["proof"][0]["proofPurpose"], "assertionMethod");

        let third = &entries[2];
        assert_eq!(
            key_ids(third),
            ("auth-key-02".to_string(), "assert-key-03".to_string())
        );
        let announced = third["parameters"]["updateKeys"].as_array().unwrap();
        assert_eq!(announced.len(), 1);
        assert_ne!(announced[0], entries[0]["parameters"]["updateKeys"][0]);

        // The verifier checks that each update is signed by the update key
        // active before it, so this also covers rotating the authorized key.
        let did = DID::from_str(entries[0]["state"]["id"].as_str().unwrap()).unwrap();
        let log = DIDLog::from_str(&text).unwrap();
        log.verify(&did).expect("rotated webvh log verifies");
    }

    #[test]
    fn missing_partner_id_leaves_the_log_and_key_store_untouched() {
        let directory = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(&directory.path().join("keys")).unwrap();
        let log_path = directory.path().join("did.jsonl");
        create_did(&store, &log_path);
        let (before, entries) = entry_lines(&log_path);
        let did = DID::from_str(entries[0]["state"]["id"].as_str().unwrap()).unwrap();

        let mut args = args_with_rotate(vec![RotateRole::All]);
        args.input = Some(log_path.to_path_buf());
        args.no_publish = false;
        args.registry_url = Some("https://identifier-reg.example".into());

        assert!(matches!(
            cmd_rotate(&store, args),
            Err(RotateError::RegistryArgs(
                crate::cmd::RegistryArgsError::PartnerIdMissing(_)
            ))
        ));
        assert_eq!(std::fs::read_to_string(&log_path).unwrap(), before);
        let entry = store.lookup(&did).unwrap().unwrap();
        assert_eq!(entry.latest_version().unwrap(), 1);
    }
}
