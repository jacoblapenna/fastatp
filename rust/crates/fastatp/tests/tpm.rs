//! `tpm::TpmKey` against `swtpm`, a whole TPM 2.0 in a program. Without it
//! these pass over themselves, unless `FASTATP_NEEDS_SWTPM` is set, as it is
//! in CI.
#![cfg(all(feature = "tpm", target_os = "linux"))]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use fastatp::crypto::Signer;
use fastatp::dagcbor::Value;
use fastatp::identity::Identity;
use fastatp::proof::{self, Expect};
use fastatp::repo::Repo;
use fastatp::resolver::KeyResolver;
use fastatp::storage::Storage;
use fastatp::tpm::{TpmError, TpmKey};

/// A TPM of its own, with a folder for what it keeps, turned off at the end.
struct SoftTpm {
    program: Child,
    folder: tempfile::TempDir,
}

impl SoftTpm {
    /// `None` when there is no `swtpm` here and nobody said there must be.
    fn start() -> Option<SoftTpm> {
        let folder = tempfile::tempdir().unwrap();
        match SoftTpm::run(folder.path()) {
            Ok(program) => Some(SoftTpm { program, folder }),
            Err(error) if std::env::var_os("FASTATP_NEEDS_SWTPM").is_none() => {
                eprintln!("skipped, no swtpm: {error}");
                None
            }
            Err(error) => panic!("swtpm did not start: {error}"),
        }
    }

    fn run(folder: &Path) -> std::io::Result<Child> {
        let socket = folder.join("socket");
        let _ = std::fs::remove_file(&socket);
        let _ = std::fs::remove_file(folder.join("control"));
        let program = Command::new("swtpm")
            .args(["socket", "--tpm2", "--flags", "not-need-init,startup-clear"])
            .arg("--tpmstate")
            .arg(format!("dir={}", folder.display()))
            .arg("--server")
            .arg(format!("type=unixio,path={}", socket.display()))
            .arg("--ctrl")
            .arg(format!(
                "type=unixio,path={}",
                folder.join("control").display()
            ))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let started = Instant::now();
        while !socket.exists() {
            assert!(
                started.elapsed() < Duration::from_secs(20),
                "swtpm is not listening"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        Ok(program)
    }

    fn socket(&self) -> PathBuf {
        self.folder.path().join("socket")
    }

    fn stop(&mut self) {
        use std::io::{Read, Write};
        if self.program.try_wait().unwrap().is_some() {
            return;
        }
        // asked, and not killed: Ubuntu's AppArmor profile for swtpm lets no
        // signal through from a confined program, such as an editor's terminal
        let control = self.folder.path().join("control");
        let mut control = std::os::unix::net::UnixStream::connect(control).unwrap();
        control.write_all(&3_u32.to_be_bytes()).unwrap(); // CMD_SHUTDOWN
        let _ = control.read(&mut [0; 4]);
        self.program.wait().unwrap();
    }

    /// Off and on again: what it kept stays, what was loaded is gone.
    fn restart(&mut self) {
        self.stop();
        self.program = SoftTpm::run(self.folder.path()).unwrap();
    }
}

impl Drop for SoftTpm {
    fn drop(&mut self) {
        self.stop();
    }
}

fn did(key: TpmKey) -> String {
    Signer::hardware(key).did_key()
}

#[test]
fn a_key_made_in_the_tpm_signs_a_repo_and_is_found_again() {
    let Some(tpm) = SoftTpm::start() else { return };
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join("pen.tpm");
    let signer = Signer::hardware(TpmKey::on(tpm.socket(), &path).unwrap());
    let did = signer.did_key();
    assert!(signer.software_key().is_none());
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);

    // no async runtime is needed
    pollster::block_on(async {
        let mut repo = Repo::create(did.as_str(), signer, Storage::memory())
            .await
            .unwrap();
        // enough that an `r` or an `s` that begins with a zero comes up
        for count in 0..300 {
            let reading = Value::map(vec![
                ("$type", Value::from("com.example.reading")),
                ("count", Value::from(count)),
            ]);
            repo.put_record("com.example.reading", "now", reading)
                .await
                .unwrap();
        }
        let proof = repo.prove("com.example.reading", "now").unwrap();
        let from = Expect::any().signer(did.as_str());
        proof::verify(&proof, &KeyResolver, from).await.unwrap();
    });

    // the next start finds the same key, and nothing else was left behind
    let again = TpmKey::on(tpm.socket(), &path).unwrap();
    assert!(format!("{again:?}").contains(&did));
    assert_eq!(Signer::hardware(again).did_key(), did);
    assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 1);
}

/// The two lines the docs show, run twice.
#[test]
fn an_identity_on_a_tpm_key_is_the_same_at_the_next_start() {
    let Some(tpm) = SoftTpm::start() else { return };
    let home = tempfile::tempdir().unwrap();
    let state = home.path().join("state");
    let storage = Storage::memory();
    let start = || {
        let pen = TpmKey::on(tpm.socket(), home.path().join("pen.tpm")).unwrap();
        let me = Identity::builder()
            .state_dir(&state)
            .storage(storage.clone())
            .signer(Signer::hardware(pen));
        pollster::block_on(me.bootstrap()).unwrap().did().to_owned()
    };
    let did = start();
    assert!(did.starts_with("did:key:zDn"), "{did}");
    assert_eq!(start(), did);
    assert!(!state.join("signing.key").exists());
}

#[test]
fn a_tpm_that_went_off_and_on_still_signs() {
    let Some(mut tpm) = SoftTpm::start() else {
        return;
    };
    let home = tempfile::tempdir().unwrap();
    let signer = Signer::hardware(TpmKey::on(tpm.socket(), home.path().join("pen.tpm")).unwrap());
    pollster::block_on(signer.sign(b"before")).unwrap();
    tpm.restart();
    pollster::block_on(signer.sign(b"after")).unwrap();

    // and while it is off, the write fails and says so
    tpm.stop();
    let refused = pollster::block_on(signer.sign(b"off")).unwrap_err();
    assert!(refused.to_string().contains("socket"), "{refused}");
    tpm.restart();
    pollster::block_on(signer.sign(b"on")).unwrap();
}

#[test]
fn another_tpms_key_is_refused_and_never_replaced() {
    let (Some(one), Some(other)) = (SoftTpm::start(), SoftTpm::start()) else {
        return;
    };
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join("pen.tpm");
    drop(TpmKey::on(one.socket(), &path).unwrap());
    let kept = std::fs::read(&path).unwrap();

    // more often than a TPM has room for keys: a refusal leaves none in it
    for _ in 0..5 {
        let refused = TpmKey::on(other.socket(), &path).unwrap_err();
        assert!(matches!(refused, TpmError::NotThisTpm { .. }), "{refused}");
    }
    assert_eq!(std::fs::read(&path).unwrap(), kept);
}

#[test]
fn starts_at_once_end_up_with_one_key() {
    let Some(tpm) = SoftTpm::start() else { return };
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join("pen.tpm");
    let dids: Vec<String> = std::thread::scope(|scope| {
        let starts: Vec<_> = (0..4)
            .map(|_| scope.spawn(|| did(TpmKey::on(tpm.socket(), &path).unwrap())))
            .collect();
        starts.into_iter().map(|one| one.join().unwrap()).collect()
    });
    assert!(dids.iter().all(|did| *did == dids[0]), "{dids:?}");
    assert_eq!(did(TpmKey::on(tpm.socket(), &path).unwrap()), dids[0]);
    assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 1);
}

#[test]
fn a_file_that_is_no_key_is_left_alone() {
    let Some(tpm) = SoftTpm::start() else { return };
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join("pen.tpm");
    drop(TpmKey::on(tpm.socket(), &path).unwrap());
    let mut cut = std::fs::read(&path).unwrap();
    cut.pop();
    for wrong in [&b""[..], b"my notes", &cut] {
        std::fs::write(&path, wrong).unwrap();
        let refused = TpmKey::on(tpm.socket(), &path).unwrap_err();
        assert!(matches!(refused, TpmError::NotAKey { .. }), "{refused}");
        assert_eq!(std::fs::read(&path).unwrap(), wrong);
    }
}

#[test]
fn a_machine_without_a_tpm_is_told_so() {
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join("pen.tpm");
    let refused = TpmKey::on(home.path().join("none"), &path).unwrap_err();
    assert!(matches!(refused, TpmError::NoTpm { .. }), "{refused}");
    assert!(!path.exists());
}

#[test]
fn a_tpm_this_user_may_not_open_names_the_group_that_may() {
    let home = tempfile::tempdir().unwrap();
    let device = home.path().join("tpm");
    std::fs::write(&device, b"").unwrap();
    std::fs::set_permissions(&device, std::fs::Permissions::from_mode(0o060)).unwrap();
    if std::fs::File::open(&device).is_ok() {
        return; // root may open anything
    }
    let refused = TpmKey::on(&device, home.path().join("pen.tpm")).unwrap_err();
    let TpmError::NotAllowed { group, .. } = &refused else {
        panic!("{refused}");
    };
    let group = group.as_deref().unwrap();
    let told = refused.to_string();
    assert!(told.contains(&format!("usermod -aG {group}")), "{told}");
    assert!(told.ends_with("then restart this computer"), "{told}");
}

/// On the machine's own chip, by hand: it leaves nothing in it.
///
/// `cargo test -p fastatp --features tpm --test tpm -- --ignored --nocapture`
#[test]
#[ignore = "needs a real TPM, and a user who may open it"]
fn the_machines_own_tpm_signs() {
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join("pen.tpm");
    let started = Instant::now();
    let signer = Signer::hardware(TpmKey::kept_in(&path).unwrap_or_else(|error| panic!("{error}")));
    println!("made {} in {:?}", signer.did_key(), started.elapsed());
    let started = Instant::now();
    for _ in 0..10 {
        pollster::block_on(signer.sign(b"a record")).unwrap();
    }
    println!("signed 10 times in {:?}", started.elapsed());
    let found = Signer::hardware(TpmKey::kept_in(&path).unwrap());
    assert_eq!(found.did_key(), signer.did_key());
    println!("found the same key again");
}
