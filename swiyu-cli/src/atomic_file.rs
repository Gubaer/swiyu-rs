//! Safe, owner-only file writes for key files, the token cache and DID logs.

use std::fs::{self, OpenOptions};
#[cfg(unix)]
use std::fs::{File, Permissions};
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use tempfile::NamedTempFile;

/// Writes `contents` to `path`, replacing any existing file atomically, so a
/// reader sees either the old or the new contents, never a truncated file. The
/// contents are flushed to disk, so this also holds after a power failure.
///
/// The parent directory is created if it is missing. On Unix the file has mode
/// 0600 from the moment it exists. On Windows it gets default permissions; the
/// user profile directory is not readable by other local accounts by default.
pub fn write(path: &Path, contents: &[u8]) -> io::Result<()> {
    let directory = parent_directory(path);
    create_directory(directory)?;
    persist(NamedTempFile::new_in(directory)?, path, contents)
}

/// Like [`write()`], but for contents that are not secret: on Unix a new file gets the usual
/// permissions (the umask applies) and an existing one keeps its own. The parent directory must
/// exist.
pub fn write_public(path: &Path, contents: &[u8]) -> io::Result<()> {
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    builder.permissions(Permissions::from_mode(0o666));
    let file = builder.tempfile_in(parent_directory(path))?;
    #[cfg(unix)]
    if let Ok(existing) = fs::metadata(path) {
        file.as_file().set_permissions(existing.permissions())?;
    }
    persist(file, path, contents)
}

fn persist(mut file: NamedTempFile, path: &Path, contents: &[u8]) -> io::Result<()> {
    file.write_all(contents)?;
    // Before the rename: otherwise the new name could point to an empty file after a crash.
    file.as_file().sync_all()?;
    file.persist(path).map_err(|error| error.error)?;
    sync_directory(parent_directory(path));
    Ok(())
}

/// The directory that contains `path`: `.` for a file name without a directory.
pub fn parent_directory(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// Like [`fs::create_dir_all`], but flushes every new directory's entry in its parent to disk.
pub fn create_directory(directory: &Path) -> io::Result<()> {
    if directory.is_dir() {
        return Ok(());
    }
    let parent = parent_directory(directory);
    create_directory(parent)?;
    match fs::create_dir(directory) {
        Ok(()) => {
            sync_directory(parent);
            Ok(())
        }
        // Another process was faster.
        Err(_) if directory.is_dir() => Ok(()),
        Err(error) => Err(error),
    }
}

/// Renames a directory within its parent directory and flushes the new name to disk.
pub fn rename_directory(from: &Path, to: &Path) -> io::Result<()> {
    fs::rename(from, to)?;
    sync_directory(parent_directory(to));
    Ok(())
}

// Flushes the names of the files in `directory`, e.g. after a rename. The file is already in place
// and some file systems do not support this, so a failure is not reported.
#[cfg(unix)]
pub(crate) fn sync_directory(directory: &Path) {
    if let Ok(handle) = File::open(directory) {
        let _ = handle.sync_all();
    }
}

// Windows cannot flush a directory.
#[cfg(not(unix))]
pub(crate) fn sync_directory(_: &Path) {}

/// Writes `contents` to `path` and flushes them to disk. Fails if the file
/// already exists.
///
/// Unlike [`write()`], it does not create the parent directory: `path` may be on
/// a removable drive, and if that is not mounted, the file must not end up on
/// another one. On Unix the file has mode 0600 from the moment it exists.
pub fn write_new(path: &Path, contents: &[u8]) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(path)?;
    file.write_all(contents)?;
    file.sync_all()?;
    sync_directory(parent_directory(path));
    Ok(())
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
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("file.txt");

        write(&path, b"secret").unwrap();

        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn public_file_has_the_usual_permissions_or_keeps_its_own() {
        let directory = tempfile::tempdir().unwrap();
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        let ordinary = directory.path().join("ordinary.txt");
        fs::write(&ordinary, "").unwrap();
        let path = directory.path().join("file.txt");

        write_public(&path, b"first").unwrap();
        assert_eq!(mode(&path), mode(&ordinary));

        fs::set_permissions(&path, Permissions::from_mode(0o640)).unwrap();
        write_public(&path, b"second").unwrap();
        assert_eq!(mode(&path), 0o640);
        assert_eq!(fs::read_to_string(&path).unwrap(), "second");
    }
}
