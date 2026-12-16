use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use serde_json::Value;
use tracing::debug;

use swiyu_core::did::DID;
use swiyu_core::didlog::verify::DIDLogVerifyError;
use swiyu_core::didlog::{DIDLog, DIDLogEntry, DIDLogError};

use crate::cmd::ResolveError;
use crate::cmd::http::{FetchError, FetchOutcome};
use crate::keystore::{KeyStore, KeyStoreError};

const DEFAULT_INPUT: &str = "did.jsonl";

#[derive(Debug, thiserror::Error)]
pub enum LogError {
    #[error("--did and --input are mutually exclusive")]
    AmbiguousSource,
    #[error("--raw and --pretty are mutually exclusive")]
    AmbiguousFormat,
    #[error("--force is only meaningful with --out")]
    ForceWithoutOut,
    #[error("file '{}' already exists; pass --force to overwrite", path.display())]
    FileExists { path: PathBuf },
    #[error("cannot read '{}': {source}", path.display())]
    ReadInput {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("cannot write '{}': {source}", path.display())]
    WriteOutput {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("write to stdout failed: {0}")]
    WriteStdout(#[source] std::io::Error),
    #[error(transparent)]
    Fetch(#[from] FetchError),
    #[error(transparent)]
    Resolve(#[from] ResolveError),
    #[error(transparent)]
    KeyStore(#[from] KeyStoreError),
    #[error("DID log parse error: {0}")]
    LogParse(#[from] DIDLogError),
    #[error("DID log failed verification: {0}")]
    Verification(#[from] DIDLogVerifyError),
    #[error("invalid --at selector '{0}': must be 'latest' or a positive integer")]
    BadSelector(String),
    #[error("no entry at index {index} (log has {total} entries)")]
    IndexOutOfRange { index: usize, total: usize },
}

pub struct ListArgs {
    pub did: Option<String>,
    pub input: Option<PathBuf>,
}

pub struct ShowArgs {
    pub did: Option<String>,
    pub input: Option<PathBuf>,
    pub out: Option<PathBuf>,
    pub force: bool,
    pub raw: bool,
    pub pretty: bool,
}

pub struct EntryArgs {
    pub did: Option<String>,
    pub input: Option<PathBuf>,
    pub at: Option<String>,
    pub out: Option<PathBuf>,
    pub force: bool,
    pub raw: bool,
    pub pretty: bool,
}

pub fn cmd_list(store: &KeyStore, args: ListArgs) -> Result<(), LogError> {
    let loaded = PersistedDIDLog::load(DIDLogSource::from_args(store, args.did, args.input)?)?;
    print_list(store, &loaded.log)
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
    write_show(&loaded, format, args.out.as_deref(), args.force)
}

pub fn cmd_entry(store: &KeyStore, args: EntryArgs) -> Result<(), LogError> {
    if args.raw && args.pretty {
        return Err(LogError::AmbiguousFormat);
    }
    if args.force && args.out.is_none() {
        return Err(LogError::ForceWithoutOut);
    }
    let selector = parse_selector(args.at.as_deref().unwrap_or("latest"))?;
    let loaded = PersistedDIDLog::load(DIDLogSource::from_args(store, args.did, args.input)?)?;
    let idx = resolve_selector(selector, &loaded.log)?;
    let format = Format::from_flags(args.out.is_some(), args.raw, args.pretty);
    write_entry(&loaded, idx, format, args.out.as_deref(), args.force)
}

// ---------------------------------------------------------------------------
// Loading

pub(crate) struct PersistedDIDLog {
    // The entries exactly as persisted. Serialising `log` again would sort the keys
    // and normalise whitespace, which changes the bytes of logs written by
    // other tools (e.g. the DID Toolbox). Appending a new entry and the `--raw`
    // output must keep the existing lines unchanged.
    pub(crate) raw_lines: Vec<String>,
    pub(crate) log: DIDLog,
    /// Local source path, if the log was read from disk. `None` when fetched via HTTPS.
    pub(crate) source_path: Option<PathBuf>,
}

/// Where a DID log is loaded from.
pub(crate) enum DIDLogSource {
    /// Fetched over HTTPS; the log must verify as this DID.
    Did(DID),
    /// Read from a local file; the log is verified against the DID in its own
    /// genesis entry.
    File(PathBuf),
}

impl DIDLogSource {
    /// Builds the source from the `--did` and `--input` arguments. `did` is a
    /// DID or a 12-character key store hash. Without either, the source is
    /// `did.jsonl` in the current directory. Giving both is an error.
    pub(crate) fn from_args(
        store: &KeyStore,
        did: Option<String>,
        input: Option<PathBuf>,
    ) -> Result<Self, LogError> {
        match (did, input) {
            (Some(_), Some(_)) => Err(LogError::AmbiguousSource),
            (Some(target), None) => Ok(Self::Did(crate::cmd::resolve_did(store, &target)?)),
            (None, Some(path)) => Ok(Self::File(path)),
            (None, None) => Ok(Self::File(PathBuf::from(DEFAULT_INPUT))),
        }
    }
}

impl PersistedDIDLog {
    /// Loads a DID log from `source` and verifies its entry chain.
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
        // `raw_lines[i]` is the source of `log.entries()[i]`.
        let raw_lines = text
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(str::to_string)
            .collect();
        let log = parse_and_verify(&text, target_did.as_ref())?;
        Ok(Self {
            raw_lines,
            log,
            source_path,
        })
    }
}

fn parse_and_verify(text: &str, target_did: Option<&DID>) -> Result<DIDLog, LogError> {
    let log = DIDLog::from_str(text)?;
    debug!("loaded {} log entries", log.entries().len());
    verify_loaded_log(&log, target_did)?;
    Ok(log)
}

// Verifies the loaded DID log against the chain integrity rules of did:webvh
// 1.0.
//
// `target_did` is the DID the user explicitly asked to resolve (`--did`); when
// present, the log MUST authenticate as that DID. When absent (a `--input`
// load), the log is verified against the DID it announces in its own genesis
// state — this catches accidental tampering but does not provide cryptographic
// provenance against an adversary who can rewrite the local file.
fn verify_loaded_log(log: &DIDLog, target_did: Option<&DID>) -> Result<(), LogError> {
    let expected_did = match target_did {
        Some(d) => d.clone(),
        None => match log.did().and_then(|s| DID::from_str(&s).ok()) {
            Some(d) => d,
            None => {
                debug!("skipping log verification (no DID in genesis state)");
                return Ok(());
            }
        },
    };

    log.verify(&expected_did)?;
    debug!("DID log signature chain verified");
    Ok(())
}

fn fetch_log(url: &str) -> Result<String, LogError> {
    debug!("GET {url}");
    match crate::cmd::http::fetch_text(url)? {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Selector {
    Latest,
    Index(usize),
}

fn parse_selector(s: &str) -> Result<Selector, LogError> {
    if s == "latest" {
        return Ok(Selector::Latest);
    }
    match s.parse::<usize>() {
        Ok(n) if n >= 1 => Ok(Selector::Index(n)),
        _ => Err(LogError::BadSelector(s.to_string())),
    }
}

fn resolve_selector(selector: Selector, log: &DIDLog) -> Result<usize, LogError> {
    let total = log.entries().len();
    match selector {
        Selector::Latest => {
            if total == 0 {
                return Err(LogError::IndexOutOfRange { index: 1, total });
            }
            Ok(total - 1)
        }
        Selector::Index(n) => {
            if n > total {
                return Err(LogError::IndexOutOfRange { index: n, total });
            }
            Ok(n - 1)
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

fn print_list(store: &KeyStore, log: &DIDLog) -> Result<(), LogError> {
    let entries = log.entries();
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

    let did_str = log.did();
    let keystore_hash = did_str.as_deref().and_then(|d| keystore_hash_for(store, d));

    let mut out = io::stdout().lock();
    writeln!(
        out,
        "DID:            {}",
        did_str.as_deref().unwrap_or("(unknown)"),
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
        let deactivated = if entry.parameters().deactivated() == Some(true) {
            "yes"
        } else {
            "no"
        };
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

fn keystore_hash_for(store: &KeyStore, did: &str) -> Option<String> {
    let parsed = DID::from_str(did).ok()?;
    store
        .lookup(&parsed)
        .ok()
        .flatten()
        .map(|e| e.hash().to_string())
}

fn write_show(
    loaded: &PersistedDIDLog,
    format: Format,
    out: Option<&Path>,
    force: bool,
) -> Result<(), LogError> {
    let body = render_show(loaded, format);
    write_body(&body, out, force, format)
}

fn write_entry(
    loaded: &PersistedDIDLog,
    index: usize,
    format: Format,
    out: Option<&Path>,
    force: bool,
) -> Result<(), LogError> {
    let body = render_entry(loaded, index, format);
    write_body(&body, out, force, format)
}

fn render_show(loaded: &PersistedDIDLog, format: Format) -> String {
    match format {
        Format::Raw => {
            let mut s = loaded.raw_lines.join("\n");
            if !s.is_empty() {
                s.push('\n');
            }
            s
        }
        Format::Pretty => {
            let mut s = String::new();
            for (i, entry) in loaded.log.entries().iter().enumerate() {
                if i > 0 {
                    s.push('\n');
                }
                s.push_str(&format_pretty_header(i, entry));
                s.push('\n');
                s.push_str(&pretty_json(entry));
                s.push('\n');
            }
            s
        }
    }
}

fn render_entry(loaded: &PersistedDIDLog, index: usize, format: Format) -> String {
    match format {
        Format::Raw => {
            let mut s = loaded.raw_lines[index].clone();
            s.push('\n');
            s
        }
        Format::Pretty => {
            let entry = &loaded.log.entries()[index];
            let mut s = format_pretty_header(index, entry);
            s.push('\n');
            s.push_str(&pretty_json(entry));
            s.push('\n');
            s
        }
    }
}

fn format_pretty_header(index: usize, entry: &DIDLogEntry) -> String {
    format!("# entry {} — {}", index + 1, entry.version_id())
}

fn pretty_json(entry: &DIDLogEntry) -> String {
    let value: Value = Value::from(entry.clone());
    serde_json::to_string_pretty(&value).expect("serializable JSON value")
}

fn write_body(
    body: &str,
    out: Option<&Path>,
    force: bool,
    _format: Format,
) -> Result<(), LogError> {
    match out {
        Some(path) => {
            if path.exists() && !force {
                return Err(LogError::FileExists {
                    path: path.to_path_buf(),
                });
            }
            fs::write(path, body).map_err(|source| LogError::WriteOutput {
                path: path.to_path_buf(),
                source,
            })
        }
        None => {
            let mut stdout = io::stdout().lock();
            stdout
                .write_all(body.as_bytes())
                .map_err(LogError::WriteStdout)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_selector_latest() {
        assert_eq!(parse_selector("latest").unwrap(), Selector::Latest);
    }

    #[test]
    fn parse_selector_numeric() {
        assert_eq!(parse_selector("3").unwrap(), Selector::Index(3));
    }

    #[test]
    fn parse_selector_rejects_zero() {
        assert!(matches!(parse_selector("0"), Err(LogError::BadSelector(_))));
    }

    #[test]
    fn parse_selector_rejects_non_numeric() {
        assert!(matches!(
            parse_selector("1-QmAbc"),
            Err(LogError::BadSelector(_))
        ));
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
        assert_eq!(persisted.log.entries().len(), 1);
    }
}
