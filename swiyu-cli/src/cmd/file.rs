use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};

use swiyu_cli::atomic_file;

use crate::terminal;

const MAX_PENDING_INDEX: u32 = 9999;

#[derive(Debug, thiserror::Error)]
#[error("cannot read '{}': {source}", path.display())]
pub struct InputError {
    path: PathBuf,
    #[source]
    source: io::Error,
}

pub(crate) fn read_input(path: &Path) -> Result<String, InputError> {
    fs::read_to_string(path).map_err(|source| InputError {
        path: path.to_path_buf(),
        source,
    })
}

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
    refuse_existing_file(path, force)?;
    let opened = if path.exists() {
        fs::OpenOptions::new().write(true).open(path)
    } else {
        tempfile::tempfile_in(atomic_file::parent_directory(path))
    };
    opened.map(drop).map_err(|source| OutputError::WriteFile {
        path: path.to_path_buf(),
        source,
    })
}

fn refuse_existing_file(path: &Path, force: bool) -> Result<(), OutputError> {
    if path.exists() && !force {
        return Err(OutputError::FileExists {
            path: path.to_path_buf(),
        });
    }
    Ok(())
}

pub(crate) fn write_output(
    content: &str,
    out: Option<&Path>,
    force: bool,
) -> Result<(), OutputError> {
    match out {
        Some(path) => {
            refuse_existing_file(path, force)?;
            fs::write(path, content).map_err(|source| OutputError::WriteFile {
                path: path.to_path_buf(),
                source,
            })
        }
        None => {
            let mut stdout = io::stdout().lock();
            // A pipe gets the exact bytes, e.g. those of `didlog show --raw`.
            let written = if stdout.is_terminal() {
                stdout.write_all(terminal::escape_lines(content).as_bytes())
            } else {
                stdout.write_all(content.as_bytes())
            };
            written.map_err(OutputError::WriteStdout)
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum WriteLogError {
    #[error(transparent)]
    Output(#[from] OutputError),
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
) -> Result<Option<PathBuf>, OutputError> {
    if let Some(path) = out {
        refuse_existing_file(path, force)?;
        replace_log(path, content).map_err(|source| OutputError::WriteFile {
            path: path.to_path_buf(),
            source,
        })?;
        return Ok(Some(path.to_path_buf()));
    }

    if let Some(path) = source_path {
        atomic_file::write(path, content.as_bytes()).map_err(|source| OutputError::WriteFile {
            path: path.to_path_buf(),
            source,
        })?;
        return Ok(Some(path.to_path_buf()));
    }

    Ok(None)
}

// Leaves either the old or the new log, never a truncated one.
fn replace_log(path: &Path, content: &str) -> io::Result<()> {
    match fs::metadata(path) {
        // For example /dev/stdout, which cannot be replaced.
        Ok(metadata) if !metadata.is_file() => fs::write(path, content),
        // A symbolic link stays one.
        Ok(_) => atomic_file::write_public(&fs::canonicalize(path)?, content.as_bytes()),
        Err(_) => atomic_file::write_public(path, content.as_bytes()),
    }
}

// Recovery path when a registry publish fails and there is no local log file
// to retry from.
pub(crate) fn write_pending_log(directory: &Path, content: &str) -> Result<PathBuf, WriteLogError> {
    for n in 1..=MAX_PENDING_INDEX {
        let path = directory.join(format!("did-pending-{n}.jsonl"));
        if path.exists() {
            continue;
        }
        atomic_file::write_public(&path, content.as_bytes()).map_err(|source| {
            OutputError::WriteFile {
                path: path.clone(),
                source,
            }
        })?;
        return Ok(path);
    }
    Err(WriteLogError::PendingExhausted {
        max: MAX_PENDING_INDEX,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn existing_file_is_only_overwritten_with_force() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("out.txt");
        fs::write(&path, "before").unwrap();

        assert!(matches!(
            write_output("after", Some(&path), false),
            Err(OutputError::FileExists { .. })
        ));
        assert_eq!(fs::read_to_string(&path).unwrap(), "before");

        write_output("after", Some(&path), true).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "after");
    }

    #[test]
    fn check_output_leaves_an_existing_file_unchanged() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("out.txt");
        fs::write(&path, "before").unwrap();

        check_output(&path, true).unwrap();

        assert_eq!(fs::read_to_string(&path).unwrap(), "before");
    }

    #[test]
    fn log_goes_to_out_and_leaves_the_source_unchanged() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("did.jsonl");
        let out = directory.path().join("updated.jsonl");
        fs::write(&source, "before").unwrap();

        let written_to = write_log("after", Some(&source), Some(&out), false).unwrap();

        assert_eq!(written_to, Some(out.clone()));
        assert_eq!(fs::read_to_string(&out).unwrap(), "after");
        assert_eq!(fs::read_to_string(&source).unwrap(), "before");
    }

    #[test]
    fn log_without_out_goes_back_to_the_source() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("did.jsonl");
        fs::write(&source, "before").unwrap();

        let written_to = write_log("after", Some(&source), None, false).unwrap();

        assert_eq!(written_to, Some(source.clone()));
        assert_eq!(fs::read_to_string(&source).unwrap(), "after");
    }

    #[test]
    fn log_without_out_and_source_is_not_written() {
        assert_eq!(write_log("content", None, None, false).unwrap(), None);
    }

    #[test]
    fn pending_log_gets_the_first_free_name_and_overwrites_nothing() {
        let directory = tempfile::tempdir().unwrap();
        let first = write_pending_log(directory.path(), "first").unwrap();
        let second = write_pending_log(directory.path(), "second").unwrap();

        assert_eq!(first, directory.path().join("did-pending-1.jsonl"));
        assert_eq!(second, directory.path().join("did-pending-2.jsonl"));
        assert_eq!(fs::read_to_string(&first).unwrap(), "first");
        assert_eq!(fs::read_to_string(&second).unwrap(), "second");
    }

    #[test]
    fn pending_log_is_refused_if_every_name_is_taken() {
        let directory = tempfile::tempdir().unwrap();
        for n in 1..=MAX_PENDING_INDEX {
            fs::write(directory.path().join(format!("did-pending-{n}.jsonl")), "").unwrap();
        }
        assert!(matches!(
            write_pending_log(directory.path(), "content"),
            Err(WriteLogError::PendingExhausted { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn log_goes_to_the_target_of_a_symbolic_link() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("target.jsonl");
        let link = directory.path().join("link.jsonl");
        fs::write(&target, "before").unwrap();
        symlink(&target, &link).unwrap();

        write_log("after", None, Some(&link), true).unwrap();

        assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
        assert_eq!(fs::read_to_string(&target).unwrap(), "after");
    }
}
