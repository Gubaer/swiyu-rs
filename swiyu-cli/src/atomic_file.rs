//! Safe, owner-only file writes for key files, the token cache and DID logs.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

/// Writes `contents` to `path`, replacing any existing file atomically, so a
/// reader sees either the old or the new contents, never a truncated file.
///
/// The parent directory is created if it is missing. On Unix the file has mode
/// 0600 from the moment it exists. On Windows it gets default permissions; the
/// user profile directory is not readable by other local accounts by default.
pub fn write(path: &Path, contents: &[u8]) -> io::Result<()> {
    let directory = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    fs::create_dir_all(directory)?;
    let mut file = tempfile::NamedTempFile::new_in(directory)?;
    file.write_all(contents)?;
    file.persist(path).map_err(|error| error.error)?;
    Ok(())
}

/// Writes `contents` to `path` and flushes them to disk. Fails if the file
/// already exists.
///
/// Unlike [`write`], it does not create the parent directory: `path` may be on
/// a removable drive, and if that is not mounted, the file must not end up on
/// another one. On Unix the file has mode 0600 from the moment it exists.
pub fn write_new(path: &Path, contents: &[u8]) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(path)?;
    file.write_all(contents)?;
    file.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replaces_an_existing_file() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("file.txt");
        fs::write(&path, "old contents that are longer").unwrap();

        write(&path, b"new").unwrap();

        assert_eq!(fs::read_to_string(&path).unwrap(), "new");
        let leftovers = fs::read_dir(directory.path()).unwrap().count();
        assert_eq!(leftovers, 1, "no temporary file is left behind");
    }

    #[test]
    fn new_file_replaces_nothing_and_creates_no_directory() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("key.pem");

        write_new(&path, b"first").unwrap();
        let error = write_new(&path, b"second").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read_to_string(&path).unwrap(), "first");

        let missing = directory.path().join("not-mounted");
        assert!(write_new(&missing.join("key.pem"), b"key").is_err());
        assert!(!missing.exists());
    }

    #[cfg(unix)]
    #[test]
    fn new_file_is_readable_only_by_the_owner() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("key.pem");
        write_new(&path, b"key").unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn creates_missing_parent_directories() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("a").join("b").join("file.txt");

        write(&path, b"contents").unwrap();

        assert_eq!(fs::read_to_string(&path).unwrap(), "contents");
    }

    #[cfg(unix)]
    #[test]
    fn file_is_readable_only_by_its_owner() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("file.txt");

        write(&path, b"secret").unwrap();

        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
