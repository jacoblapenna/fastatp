//! Files that are still there, and still whole, after a power cut.
//!
//! Syncing a file keeps its bytes. Its name is kept by its folder, which is
//! synced by itself: until it is, a power cut can leave the bytes with no
//! name, and the next start finds nothing where the key was.

use std::fs;
use std::io;
use std::path::Path;

/// Who may read a file that is written.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Readable {
    /// Its owner alone, from the moment it is made (on Unix).
    Owner,
    /// Whoever the process's umask lets.
    Umask,
}

/// Put `bytes` at `path` in place of what is there. A power cut leaves the
/// old file or the new one, never half of either, and once this returns it
/// leaves the new one. A `path` that is a link stays one: the file it names
/// is replaced.
pub(crate) fn replace(path: &Path, bytes: &[u8], readable: Readable) -> io::Result<()> {
    let path = &fs::canonicalize(path).unwrap_or_else(|_| path.to_owned());
    let mut partial = path.as_os_str().to_owned();
    partial.push(".partial");
    let partial = Path::new(&partial);
    // one that a cut left behind may be open to more than this one is
    match fs::remove_file(partial) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let written = write_new(partial, bytes, readable).and_then(|()| fs::rename(partial, path));
    if written.is_err() {
        let _ = fs::remove_file(partial);
    }
    written?;
    sync_folder_of(path)
}

/// Write a file that is not there yet, and sync its bytes. Its name is not
/// kept until [`sync_folder_of`].
pub(crate) fn write_new(path: &Path, bytes: &[u8], readable: Readable) -> io::Result<()> {
    use std::io::Write;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if readable == Readable::Owner {
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    }
    #[cfg(not(unix))]
    let _ = readable;
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// Make `folder` and the folders above it that are missing, and keep their
/// names.
pub(crate) fn create_dir_all(folder: &Path) -> io::Result<()> {
    let missing: Vec<&Path> = folder
        .ancestors()
        .take_while(|above| !above.as_os_str().is_empty() && !above.exists())
        .collect();
    fs::create_dir_all(folder)?;
    missing.into_iter().try_for_each(sync_folder_of)
}

/// Keep the name `path` has in its folder. Only Unix lets a folder be
/// synced, and a filesystem that cannot do it is let be.
pub(crate) fn sync_folder_of(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        let folder = match path.parent() {
            Some(folder) if !folder.as_os_str().is_empty() => folder,
            _ => Path::new("."),
        };
        match fs::File::open(folder)?.sync_all() {
            Err(error)
                if !matches!(
                    error.kind(),
                    io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
                ) =>
            {
                return Err(error);
            }
            _ => {}
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn a_file_is_replaced_whole_and_nothing_is_left_beside_it() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("signing.key");
        fs::write(&key, b"the old one, and longer").unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
        // what a cut in the middle of an earlier write left
        fs::write(dir.path().join("signing.key.partial"), b"hal").unwrap();

        replace(&key, b"new", Readable::Owner).unwrap();

        assert_eq!(fs::read(&key).unwrap(), b"new");
        assert_eq!(mode(&key), 0o600);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn a_write_that_fails_leaves_the_old_file() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("signing.key");
        fs::write(&key, b"old").unwrap();
        // nothing can be written beside it
        fs::create_dir(dir.path().join("signing.key.partial")).unwrap();

        assert!(replace(&key, b"new", Readable::Owner).is_err());
        assert_eq!(fs::read(&key).unwrap(), b"old");
    }

    #[test]
    fn a_link_stays_a_link() {
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = dir.path().join("elsewhere");
        fs::write(&elsewhere, b"old").unwrap();
        let key = dir.path().join("signing.key");
        std::os::unix::fs::symlink(&elsewhere, &key).unwrap();

        replace(&key, b"new", Readable::Owner).unwrap();

        assert!(fs::symlink_metadata(&key).unwrap().is_symlink());
        assert_eq!(fs::read(&elsewhere).unwrap(), b"new");
    }

    #[test]
    fn folders_are_made_as_deep_as_asked_and_again() {
        let dir = tempfile::tempdir().unwrap();
        let deep = dir.path().join("a/b/c");
        create_dir_all(&deep).unwrap();
        create_dir_all(&deep).unwrap();
        assert!(deep.is_dir());
    }
}
