use std::fs;
use std::io::{self, Write};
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
        source: io::Error,
    },
    #[error("cannot write to stdout: {0}")]
    WriteStdout(#[source] io::Error),
}

// Finds the errors `write_output` would run into, without changing `path`. For commands that take
// an irreversible step before they have the content to write.
pub(crate) fn check_output(path: &Path, force: bool) -> Result<(), OutputError> {
    if path.exists() && !force {
        return Err(OutputError::FileExists {
            path: path.to_path_buf(),
        });
    }
    let opened = if path.exists() {
        fs::OpenOptions::new().write(true).open(path)
    } else {
        let directory = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        tempfile::tempfile_in(directory)
    };
    opened.map(drop).map_err(|source| OutputError::WriteFile {
        path: path.to_path_buf(),
        source,
    })
}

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
        None => io::stdout()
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
        source: io::Error,
    },
    #[error(
        "could not allocate a fallback file: did-pending-1.jsonl through did-pending-{max}.jsonl all exist; remove old pending files and retry"
    )]
    PendingExhausted { max: u32 },
}

// Returns `None` when there is neither `out` nor `source_path`, i.e. the log
// was fetched over HTTPS and is persisted only by publishing it.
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

// Recovery path when a registry publish fails and there is no local log file
// to retry from.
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
