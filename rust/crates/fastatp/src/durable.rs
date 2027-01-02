//! Files that are still there, and still whole, after a power cut.
//!
//! Syncing a file keeps its bytes. Its name is kept by its folder, which is
//! synced by itself: until it is, a power cut can leave the bytes with no
//! name, and the next start finds nothing where the key was.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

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
/// is replaced, or made if it is not there.
pub(crate) fn replace(path: &Path, bytes: &[u8], readable: Readable) -> io::Result<()> {
    let mut path = path.to_owned();
    // as many links as Linux follows
    for _ in 0..40 {
        let Ok(named) = fs::read_link(&path) else {
            break;
        };
        path = path.parent().unwrap_or(Path::new("")).join(named);
    }
    let beside = write_beside(&path, bytes, readable)?;
    if let Err(error) = fs::rename(&beside, &path) {
        let _ = fs::remove_file(&beside);
        return Err(error);
    }
    sync_folder_of(&path)
}

/// Put `bytes` at `path` unless a file is there already, which is then
/// `AlreadyExists` and left as it is.
///
/// Written whole beside its place and then linked there, so that a write
/// cut short leaves no half a key where the next start would read it. Its
/// folder is synced last, also when another's file is the one there: a key
/// whose public half has been given out has to outlive a power cut.
#[cfg(any(feature = "tunnel", feature = "tpm"))]
pub(crate) fn keep_new(path: &Path, bytes: &[u8], readable: Readable) -> io::Result<()> {
    let beside = write_beside(path, bytes, readable)?;
    let kept = match fs::hard_link(&beside, path) {
        // where files cannot be linked (some phones, FAT)
        Err(error) if error.kind() != io::ErrorKind::AlreadyExists => claim_and_move(&beside, path),
        linked => linked,
    };
    let _ = fs::remove_file(&beside);
    match kept {
        Err(error) if error.kind() != io::ErrorKind::AlreadyExists => Err(error),
        kept => sync_folder_of(path).and(kept),
    }
}

/// Move `beside` to `path` unless a file is there. The name is taken first,
/// with an empty file that only one writer can make. Another start can read
/// that empty file, or a cut between the two steps can leave it: that is no
/// key, which is an error, and never a second key.
#[cfg(any(feature = "tunnel", feature = "tpm"))]
fn claim_and_move(beside: &Path, path: &Path) -> io::Result<()> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    fs::rename(beside, path).inspect_err(|_| {
        let _ = fs::remove_file(path);
    })
}

/// Write a new file beside `path`, sync its bytes and say where it is, for
/// the caller to move into place. Its name is one that nobody else holds:
/// not another writer, and not a write that a power cut left behind.
pub(crate) fn write_beside(path: &Path, bytes: &[u8], readable: Readable) -> io::Result<PathBuf> {
    use std::io::Write;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if readable == Readable::Owner {
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    }
    #[cfg(not(unix))]
    let _ = readable;
    let mut count = 0_u32;
    let (mut file, beside) = loop {
        let mut beside = path.as_os_str().to_owned();
        beside.push(format!(".partial{count}"));
        match options.open(&beside) {
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => count += 1,
            opened => break (opened?, PathBuf::from(beside)),
        }
    };
    if let Err(error) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&beside);
        return Err(error);
    }
    Ok(beside)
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
    fn a_file_is_replaced_whole_beside_what_a_cut_left() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("signing.key");
        fs::write(&key, b"the old one, and longer").unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
        // a cut's, or another writer's: not ours to touch
        let other = dir.path().join("signing.key.partial0");
        fs::write(&other, b"hal").unwrap();

        replace(&key, b"new", Readable::Owner).unwrap();

        assert_eq!(fs::read(&key).unwrap(), b"new");
        assert_eq!(mode(&key), 0o600);
        assert_eq!(fs::read(&other).unwrap(), b"hal");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    #[test]
    fn what_is_written_beside_is_its_owners_alone() {
        let dir = tempfile::tempdir().unwrap();
        let beside = write_beside(&dir.path().join("k"), b"new", Readable::Owner).unwrap();
        assert_eq!(mode(&beside), 0o600);
    }

    #[test]
    fn a_move_that_fails_leaves_nothing_behind() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("signing.key");
        fs::create_dir(&folder).unwrap();
        assert!(replace(&folder, b"new", Readable::Owner).is_err());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn writers_at_once_never_mix_what_they_write() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("signing.key");
        std::thread::scope(|scope| {
            for writer in 0..8_u8 {
                let key = &key;
                scope.spawn(move || {
                    for _ in 0..20 {
                        replace(key, &[writer; 4096], Readable::Owner).unwrap();
                        let read = fs::read(key).unwrap();
                        assert_eq!(read.len(), 4096);
                        assert!(read.iter().all(|byte| *byte == read[0]));
                    }
                });
            }
        });
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[cfg(any(feature = "tunnel", feature = "tpm"))]
    #[test]
    fn where_files_cannot_be_linked_one_writer_still_wins() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("pen.tpm");
        let won: Vec<u8> = std::thread::scope(|scope| {
            let writers: Vec<_> = (0..8_u8)
                .map(|writer| {
                    let key = &key;
                    scope.spawn(move || {
                        let beside = write_beside(key, &[writer; 64], Readable::Owner).unwrap();
                        claim_and_move(&beside, key).is_ok().then_some(writer)
                    })
                })
                .collect();
            writers
                .into_iter()
                .filter_map(|writer| writer.join().unwrap())
                .collect()
        });
        assert_eq!(won.len(), 1);
        assert_eq!(fs::read(&key).unwrap(), [won[0]; 64]);
        assert_eq!(mode(&key), 0o600);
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

        // also one whose file is not there yet, named from its own folder
        fs::create_dir(dir.path().join("kept")).unwrap();
        let link = dir.path().join("rotation.key");
        std::os::unix::fs::symlink("kept/rotation.key", &link).unwrap();
        replace(&link, b"new", Readable::Owner).unwrap();
        assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
        assert_eq!(
            fs::read(dir.path().join("kept/rotation.key")).unwrap(),
            b"new"
        );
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
