use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use swiyu_cli::atomic_file;

const MAX_PENDING_INDEX: u32 = 9999;

#[derive(Debug, thiserror::Error)]
pub enum OutputError {
    #[error("file '{}' already exists; pass --force to overwrite", path.display())]
    FileExists { path: PathBuf },
    #[error("cannot write '{}': {source}", path.display())]
    WriteFile {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("cannot write to stdout: {0}")]
    WriteStdout(#[source] std::io::Error),
}

/// Writes `content` to `out`, refusing to overwrite an existing file unless
/// `force`, or to stdout when `out` is `None`.
pub(crate) fn write_output(
    content: &str,
    out: Option<&Path>,
    force: bool,
) -> Result<(), OutputError> {
    match out {
        Some(path) => {
            if path.exists() && !force {
                return Err(OutputError::FileExists {
                    path: path.to_path_buf(),
                });
            }
            fs::write(path, content).map_err(|source| OutputError::WriteFile {
                path: path.to_path_buf(),
                source,
            })
        }
        None => std::io::stdout()
            .lock()
            .write_all(content.as_bytes())
            .map_err(OutputError::WriteStdout),
    }
}

#[derive(Debug, thiserror::Error)]
pub enum WriteLogError {
    #[error(transparent)]
    Output(#[from] OutputError),
    #[error("cannot write '{}': {source}", path.display())]
    WriteOutput {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error(
        "could not allocate a fallback file: did-pending-1.jsonl through did-pending-{max}.jsonl all exist; remove old pending files and retry"
    )]
    PendingExhausted { max: u32 },
}

/// Writes the DID log to either an explicit `out` path (with overwrite gated
/// by `force`) or atomically back to `source_path` when `out` is `None`.
/// Returns the written path, or `None` if neither destination was provided
/// (i.e. the log was loaded over HTTPS via `--did` and the caller did not
/// pass `--out`). In that case the caller is expected to publish the log to
/// the registry; persistence relies on the publish step.
pub(crate) fn write_log(
    content: &str,
    source_path: Option<&Path>,
    out: Option<&Path>,
    force: bool,
) -> Result<Option<PathBuf>, WriteLogError> {
    if let Some(path) = out {
        write_output(content, Some(path), force)?;
        return Ok(Some(path.to_path_buf()));
    }

    if let Some(source) = source_path {
        atomic_file::write(source, content.as_bytes()).map_err(|source_err| {
            WriteLogError::WriteOutput {
                path: source.to_path_buf(),
                source: source_err,
            }
        })?;
        return Ok(Some(source.to_path_buf()));
    }

    Ok(None)
}

/// Writes `content` to the lowest-numbered free `did-pending-<N>.jsonl` in the
/// current working directory, where `N` is a positive integer. Used as a
/// recovery path when a registry publish fails and there is no local log file
/// to retry from. Returns the chosen path.
pub(crate) fn write_pending_log(content: &str) -> Result<PathBuf, WriteLogError> {
    for n in 1..=MAX_PENDING_INDEX {
        let path = PathBuf::from(format!("did-pending-{n}.jsonl"));
        if path.exists() {
            continue;
        }
        fs::write(&path, content).map_err(|source| WriteLogError::WriteOutput {
            path: path.clone(),
            source,
        })?;
        return Ok(path);
    }
    Err(WriteLogError::PendingExhausted {
        max: MAX_PENDING_INDEX,
    })
}
