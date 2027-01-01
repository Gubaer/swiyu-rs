use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::str::FromStr;

use serde_json::Value;
use tracing::debug;

use swiyu_core::did::{DID, DIDError};
use swiyu_core::didlog::verify::DIDLogVerifyError;
use swiyu_core::didlog::{DIDLog, DIDLogEntry, DIDLogError, VerifiedDIDLog};

use crate::cmd::file::{self, OutputError};
use crate::cmd::http::{self, FetchError, FetchOutcome};
use crate::keystore::{DIDTarget, KeyStore, KeyStoreError};

const DEFAULT_INPUT: &str = "did.jsonl";

#[derive(Debug, thiserror::Error)]
pub enum LogError {
    #[error("--did and --input are mutually exclusive")]
    AmbiguousSource,
    #[error("--raw and --pretty are mutually exclusive")]
    AmbiguousFormat,
    #[error("the DID log's DID is invalid: {0}")]
    Did(#[from] DIDError),
    #[error("the DID log cannot be verified: its latest DID document has no id")]
    DidMissing,
    #[error("--force is only meaningful with --out")]
    ForceWithoutOut,
    #[error("cannot read '{}': {source}", path.display())]
    ReadInput {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error(transparent)]
    Output(#[from] OutputError),
    #[error("write to stdout failed: {0}")]
    WriteStdout(#[source] io::Error),
    #[error(transparent)]
    Fetch(#[from] FetchError),
    #[error(transparent)]
    KeyStore(#[from] KeyStoreError),
    #[error("DID log parse error: {0}")]
    LogParse(#[from] DIDLogError),
    #[error("DID log failed verification: {0}")]
    Verification(#[from] DIDLogVerifyError),
    #[error("no entry at index {index} (log has {total} entries)")]
    IndexOutOfRange { index: usize, total: usize },
}

pub struct ListArgs {
    pub did: Option<DIDTarget>,
    pub input: Option<PathBuf>,
}

pub struct ShowArgs {
    pub did: Option<DIDTarget>,
    pub input: Option<PathBuf>,
    pub out: Option<PathBuf>,
    pub force: bool,
    pub raw: bool,
    pub pretty: bool,
}

pub struct EntryArgs {
    pub did: Option<DIDTarget>,
    pub input: Option<PathBuf>,
    pub at: Selector,
    pub out: Option<PathBuf>,
    pub force: bool,
    pub raw: bool,
    pub pretty: bool,
}

pub fn cmd_list(store: &KeyStore, args: ListArgs) -> Result<(), LogError> {
    let loaded = PersistedDIDLog::load(DIDLogSource::from_args(store, args.did, args.input)?)?;
    print_list(store, &loaded)
}

pub fn cmd_show(store: &KeyStore, args: ShowArgs) -> Result<(), LogError> {
    if args.raw && args.pretty {
        return Err(LogError::AmbiguousFormat);
    }
    if args.force && args.out.is_none() {
        return Err(LogError::ForceWithoutOut);
    }
    let loaded = PersistedDIDLog::load(DIDLogSource::from_args(store, args.did, args.input)?)?;
    let format = Format::from_flags(args.out.is_some(), args.raw, args.pretty);
    let body = loaded.render(format);
    file::write_output(&body, args.out.as_deref(), args.force)?;
    Ok(())
}

pub fn cmd_entry(store: &KeyStore, args: EntryArgs) -> Result<(), LogError> {
    if args.raw && args.pretty {
        return Err(LogError::AmbiguousFormat);
    }
    if args.force && args.out.is_none() {
        return Err(LogError::ForceWithoutOut);
    }
    let loaded = PersistedDIDLog::load(DIDLogSource::from_args(store, args.did, args.input)?)?;
    let idx = args.at.position_in(loaded.entries().len())?;
    let format = Format::from_flags(args.out.is_some(), args.raw, args.pretty);
    let body = loaded.render_entry(idx, format);
    file::write_output(&body, args.out.as_deref(), args.force)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Loading

#[expect(clippy::upper_case_acronyms, reason = "DID is written in capitals")]
pub(crate) struct PersistedDIDLog {
    // The entries exactly as persisted. Serialising `log` again would sort the keys
    // and normalise whitespace, which changes the bytes of logs written by
    // other tools (e.g. the DID Toolbox). Appending a new entry and the `--raw`
    // output must keep the existing lines unchanged.
    pub(crate) raw_lines: Vec<String>,
    // `None` for an empty file.
    pub(crate) log: Option<VerifiedDIDLog>,
    // `None` when fetched over HTTPS.
    pub(crate) source_path: Option<PathBuf>,
}

#[expect(clippy::upper_case_acronyms, reason = "DID is written in capitals")]
pub(crate) enum DIDLogSource {
    // Fetched over HTTPS; the log must verify as this DID.
    Did(DID),
    // Read from a local file; the log is verified against the DID in its own
    // latest entry.
    File(PathBuf),
}

impl DIDLogSource {
    // `did` is a DID or a key store hash. Without either, the source is `did.jsonl`
    // in the current directory.
    pub(crate) fn from_args(
        store: &KeyStore,
        did: Option<DIDTarget>,
        input: Option<PathBuf>,
    ) -> Result<Self, LogError> {
        match (did, input) {
            (Some(_), Some(_)) => Err(LogError::AmbiguousSource),
            (Some(target), None) => Ok(Self::Did(store.resolve_did(&target)?)),
            (None, Some(path)) => Ok(Self::File(path)),
            (None, None) => Ok(Self::File(PathBuf::from(DEFAULT_INPUT))),
        }
    }
}

impl PersistedDIDLog {
    pub(crate) fn load(source: DIDLogSource) -> Result<Self, LogError> {
        let (text, source_path, target_did) = match source {
            DIDLogSource::Did(did) => {
                let url = did.log_url();
                debug!("resolved DID to log URL: {}", url);
                (fetch_log(&url)?, None, Some(did))
            }
            DIDLogSource::File(path) => {
                debug!("reading DID log from {}", path.display());
                let text = fs::read_to_string(&path).map_err(|source| LogError::ReadInput {
                    path: path.clone(),
                    source,
                })?;
                (text, Some(path), None)
            }
        };
        // Skip blank lines exactly like `DIDLog::from_str`, so that
        // `raw_lines[i]` is the source of `entries()[i]`.
        let raw_lines = text
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(str::to_string)
            .collect();
        let log = DIDLog::from_str(&text)?;
        debug!("loaded {} log entries", log.entries().len());
        let log = verify_loaded_log(log, target_did.as_ref())?;
        Ok(Self {
            raw_lines,
            log,
            source_path,
        })
    }
}

// Verifies the loaded DID log against the chain integrity rules of did:webvh
// 1.0.
//
// `target_did` is the DID the user explicitly asked to resolve (`--did`); when
// present, the log MUST authenticate as that DID. When absent (a `--input`
// load), the log is verified against the DID it announces in its own latest
// state — this catches accidental tampering but does not provide cryptographic
// provenance against an adversary who can rewrite the local file.
fn verify_loaded_log(
    log: DIDLog,
    target_did: Option<&DID>,
) -> Result<Option<VerifiedDIDLog>, LogError> {
    let expected_did = match target_did {
        Some(d) => d.clone(),
        None => match log.did()? {
            Some(d) => d,
            // Nothing to verify. The commands that need an entry report the empty log.
            None if log.entries().is_empty() => return Ok(None),
            None => return Err(LogError::DidMissing),
        },
    };

    let log = log.verify(&expected_did)?;
    debug!("DID log signature chain verified");
    Ok(Some(log))
}

fn fetch_log(url: &str) -> Result<String, LogError> {
    debug!("GET {url}");
    match http::fetch_text(&http::https_client()?, url)? {
        FetchOutcome::Ok(text) => Ok(text),
        // A missing DID log is a hard error here — unlike a trust-registry
        // lookup, where 404 means "absent" — so surface it as a 404 HttpStatus.
        FetchOutcome::NotFound => Err(LogError::Fetch(FetchError::HttpStatus {
            url: url.to_string(),
            status: 404,
            body: String::new(),
        })),
    }
}

// ---------------------------------------------------------------------------
// Selector

// The entry `didlog entry --at` selects: `latest` or a 1-based index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Selector {
    Latest,
    Index(usize),
}

#[derive(Debug, thiserror::Error)]
#[error("invalid selector '{0}': must be 'latest' or a positive integer")]
pub struct InvalidSelector(String);

impl FromStr for Selector {
    type Err = InvalidSelector;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if text == "latest" {
            return Ok(Self::Latest);
        }
        match text.parse::<usize>() {
            Ok(index) if index >= 1 => Ok(Self::Index(index)),
            _ => Err(InvalidSelector(text.to_string())),
        }
    }
}

impl Selector {
    // The 0-based position of the selected entry in a log with `total` entries.
    fn position_in(self, total: usize) -> Result<usize, LogError> {
        match self {
            Self::Latest => {
                if total == 0 {
                    return Err(LogError::IndexOutOfRange { index: 1, total });
                }
                Ok(total - 1)
            }
            Self::Index(index) => {
                if index > total {
                    return Err(LogError::IndexOutOfRange { index, total });
                }
                Ok(index - 1)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Output

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    Raw,
    Pretty,
}

impl Format {
    fn from_flags(to_file: bool, raw: bool, pretty: bool) -> Format {
        if raw {
            Format::Raw
        } else if pretty {
            Format::Pretty
        } else if to_file {
            Format::Raw
        } else {
            Format::Pretty
        }
    }
}

fn print_list(store: &KeyStore, persisted: &PersistedDIDLog) -> Result<(), LogError> {
    let entries = persisted.entries();
    let version_id_width = entries
        .iter()
        .map(|e| e.version_id().len())
        .max()
        .unwrap_or(10)
        .max("VERSION-ID".len());
    let version_time_width = entries
        .iter()
        .map(|e| e.version_time().len())
        .max()
        .unwrap_or(0)
        .max("VERSION-TIME".len());

    // An empty log has no DID.
    let did = persisted.log.as_ref().map(VerifiedDIDLog::did);
    let keystore_hash = did
        .and_then(|did| store.lookup(did).ok().flatten())
        .map(|entry| entry.hash().to_string());

    let mut out = io::stdout().lock();
    writeln!(
        out,
        "DID:            {}",
        did.map(|did| did.to_string())
            .unwrap_or_else(|| "(unknown)".to_string()),
    )
    .map_err(LogError::WriteStdout)?;
    writeln!(
        out,
        "Keystore hash:  {}",
        keystore_hash.as_deref().unwrap_or("(not in keystore)"),
    )
    .map_err(LogError::WriteStdout)?;
    writeln!(out).map_err(LogError::WriteStdout)?;

    writeln!(
        out,
        "{vid:<vid_w$}  {vt:<vt_w$}  DEACTIVATED",
        vid = "VERSION-ID",
        vid_w = version_id_width,
        vt = "VERSION-TIME",
        vt_w = version_time_width,
    )
    .map_err(LogError::WriteStdout)?;
    for entry in entries {
        let deactivated = if entry.is_deactivation() { "yes" } else { "no" };
        writeln!(
            out,
            "{vid:<vid_w$}  {vt:<vt_w$}  {d}",
            vid = entry.version_id(),
            vid_w = version_id_width,
            vt = entry.version_time(),
            vt_w = version_time_width,
            d = deactivated,
        )
        .map_err(LogError::WriteStdout)?;
    }
    Ok(())
}

impl PersistedDIDLog {
    pub(crate) fn entries(&self) -> &[DIDLogEntry] {
        match &self.log {
            Some(log) => log.entries(),
            None => &[],
        }
    }

    fn render(&self, format: Format) -> String {
        let mut s = String::new();
        for index in 0..self.entries().len() {
            if index > 0 && format == Format::Pretty {
                // Blank line between pretty entries.
                s.push('\n');
            }
            s.push_str(&self.render_entry(index, format));
        }
        s
    }

    fn render_entry(&self, index: usize, format: Format) -> String {
        match format {
            Format::Raw => format!("{}\n", self.raw_lines[index]),
            Format::Pretty => {
                let entry = &self.entries()[index];
                // A parsed entry converts to a JSON object of strings, arrays
                // and objects, which serde_json always serialises. So expect()
                // is fine.
                let json = serde_json::to_string_pretty(&Value::from(entry.clone()))
                    .expect("log entry serialises to JSON");
                format!("# entry {} — {}\n{json}\n", index + 1, entry.version_id())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_selector_latest() {
        assert_eq!(Selector::from_str("latest").unwrap(), Selector::Latest);
    }

    #[test]
    fn parse_selector_numeric() {
        assert_eq!(Selector::from_str("3").unwrap(), Selector::Index(3));
    }

    #[test]
    fn parse_selector_rejects_zero() {
        assert!(Selector::from_str("0").is_err());
    }

    #[test]
    fn parse_selector_rejects_non_numeric() {
        assert!(Selector::from_str("1-QmAbc").is_err());
    }

    #[test]
    fn from_flags_defaults() {
        assert_eq!(Format::from_flags(false, false, false), Format::Pretty);
        assert_eq!(Format::from_flags(true, false, false), Format::Raw);
    }

    #[test]
    fn from_flags_overrides() {
        assert_eq!(Format::from_flags(false, true, false), Format::Raw);
        assert_eq!(Format::from_flags(true, false, true), Format::Pretty);
    }

    #[test]
    fn raw_lines_skip_blank_lines_like_the_parsed_log() {
        let entry =
            include_str!("../../../swiyu-core/tests/fixtures/valid_webvh_log.jsonl").trim_end();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("did.jsonl");
        fs::write(&path, format!("\n   \n{entry}\n\n")).unwrap();

        let persisted = PersistedDIDLog::load(DIDLogSource::File(path)).unwrap();

        assert_eq!(persisted.raw_lines, vec![entry.to_string()]);
        assert_eq!(persisted.entries().len(), 1);
    }

    // Two entries: genesis and one rotation.
    const ROTATED_LOG: &str =
        include_str!("../../../swiyu-core/tests/fixtures/valid_webvh_rotated_log.jsonl");

    fn store_and_log() -> (tempfile::TempDir, KeyStore, PathBuf) {
        let directory = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(&directory.path().join("keys")).unwrap();
        let path = directory.path().join("did.jsonl");
        fs::write(&path, ROTATED_LOG).unwrap();
        (directory, store, path)
    }

    fn show_args(input: PathBuf, out: Option<PathBuf>) -> ShowArgs {
        ShowArgs {
            did: None,
            input: Some(input),
            out,
            force: false,
            raw: false,
            pretty: false,
        }
    }

    fn entry_args(input: PathBuf, at: Selector, out: Option<PathBuf>) -> EntryArgs {
        EntryArgs {
            did: None,
            input: Some(input),
            at,
            out,
            force: false,
            raw: false,
            pretty: false,
        }
    }

    #[test]
    fn show_saves_the_log_exactly_as_persisted() {
        let (directory, store, input) = store_and_log();
        let out = directory.path().join("copy.jsonl");

        cmd_show(&store, show_args(input, Some(out.clone()))).unwrap();

        assert_eq!(
            fs::read_to_string(out).unwrap().trim_end(),
            ROTATED_LOG.trim_end()
        );
    }

    #[test]
    fn entry_saves_the_selected_entry() {
        let (directory, store, input) = store_and_log();
        let lines: Vec<&str> = ROTATED_LOG.lines().collect();
        for (at, expected) in [
            (Selector::Index(1), lines[0]),
            (Selector::Index(2), lines[1]),
            (Selector::Latest, lines[1]),
        ] {
            let out = directory.path().join("entry.json");
            let mut args = entry_args(input.clone(), at, Some(out.clone()));
            args.force = true;
            cmd_entry(&store, args).unwrap();
            assert_eq!(fs::read_to_string(out).unwrap().trim_end(), expected);
        }
    }

    #[test]
    fn entry_after_the_last_one_is_out_of_range() {
        let (_directory, store, input) = store_and_log();
        assert!(matches!(
            cmd_entry(&store, entry_args(input, Selector::Index(3), None)),
            Err(LogError::IndexOutOfRange { index: 3, total: 2 })
        ));
    }

    #[test]
    fn latest_entry_of_an_empty_log_is_out_of_range() {
        assert!(matches!(
            Selector::Latest.position_in(0),
            Err(LogError::IndexOutOfRange { total: 0, .. })
        ));
    }

    #[test]
    fn pretty_output_names_every_entry() {
        let (_directory, _store, input) = store_and_log();
        let persisted = PersistedDIDLog::load(DIDLogSource::File(input)).unwrap();

        let text = persisted.render(Format::Pretty);

        for (index, entry) in persisted.entries().iter().enumerate() {
            let heading = format!("# entry {} — {}\n", index + 1, entry.version_id());
            assert!(text.contains(&heading), "{text}");
        }
    }

    #[test]
    fn conflicting_output_flags_are_rejected() {
        let (_directory, store, input) = store_and_log();

        let mut show = show_args(input.clone(), None);
        show.raw = true;
        show.pretty = true;
        assert!(matches!(
            cmd_show(&store, show),
            Err(LogError::AmbiguousFormat)
        ));
        let mut show = show_args(input.clone(), None);
        show.force = true;
        assert!(matches!(
            cmd_show(&store, show),
            Err(LogError::ForceWithoutOut)
        ));

        let mut entry = entry_args(input.clone(), Selector::Latest, None);
        entry.raw = true;
        entry.pretty = true;
        assert!(matches!(
            cmd_entry(&store, entry),
            Err(LogError::AmbiguousFormat)
        ));
        let mut entry = entry_args(input, Selector::Latest, None);
        entry.force = true;
        assert!(matches!(
            cmd_entry(&store, entry),
            Err(LogError::ForceWithoutOut)
        ));
    }

    #[test]
    fn did_and_input_cannot_be_combined() {
        let (_directory, store, input) = store_and_log();
        let did = DIDTarget::from_str(
            "did:webvh:QmAbc123xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:example.com",
        )
        .unwrap();
        assert!(matches!(
            DIDLogSource::from_args(&store, Some(did), Some(input)),
            Err(LogError::AmbiguousSource)
        ));
    }

    #[test]
    fn missing_input_file_is_reported_with_its_path() {
        let (directory, _store, _) = store_and_log();
        let missing = directory.path().join("missing.jsonl");
        match PersistedDIDLog::load(DIDLogSource::File(missing.clone())) {
            Err(LogError::ReadInput { path, .. }) => assert_eq!(path, missing),
            _ => panic!("expected ReadInput"),
        }
    }

    #[test]
    fn log_file_without_a_did_is_not_loaded() {
        let (_directory, _store, input) = store_and_log();
        let mut lines: Vec<Value> = ROTATED_LOG
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        lines[1]["state"].as_object_mut().unwrap().remove("id");
        fs::write(&input, format!("{}\n{}\n", lines[0], lines[1])).unwrap();

        assert!(matches!(
            PersistedDIDLog::load(DIDLogSource::File(input)),
            Err(LogError::DidMissing)
        ));
    }

    #[test]
    fn tampered_log_file_is_not_loaded() {
        let (_directory, _store, input) = store_and_log();
        fs::write(
            &input,
            ROTATED_LOG.replacen("auth-key-01", "auth-key-09", 1),
        )
        .unwrap();
        assert!(matches!(
            PersistedDIDLog::load(DIDLogSource::File(input)),
            Err(LogError::Verification(_))
        ));
    }
}
