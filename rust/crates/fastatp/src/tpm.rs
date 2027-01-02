//! A signing key made in this machine's TPM, which never leaves it.
//!
//! The `tpm` feature, off by default (ADR 0021). A TPM is a small chip most
//! laptops and many servers have. It makes a key, signs with it, and has no
//! command that gives the private half out. [`TpmKey`] is such a key behind
//! [`HardwareSigner`], the seam any device plugs into, so nothing else in
//! FastATP knows it is there:
//!
//! ```no_run
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! use fastatp::crypto::Signer;
//! use fastatp::identity::Identity;
//! use fastatp::tpm::TpmKey;
//!
//! let pen = Signer::hardware(TpmKey::kept_in("pen.tpm")?);
//! let me = Identity::builder().state_dir("state").signer(pen).bootstrap().await?;
//! # Ok(()) }
//! ```
//!
//! What it gives, and what it does not:
//!
//! - **Nobody can copy the key**, not even the machine's administrator. The
//!   file holds the private half encrypted by the TPM that made it, and is of
//!   no use to another.
//! - **Whoever can run a program as this user can have it sign**, for as long
//!   as they can. The chip keeps the key and does not ask who is calling.
//! - **The key is gone with the chip**, or when the TPM is cleared (a setting
//!   in the firmware), or with the file. A `did:key` is gone with it. A
//!   `did:web` moves to a new pen with its rotation key, so keep that one
//!   somewhere else.
//!
//! It is for Linux, where the kernel shares the TPM between programs at
//! `/dev/tpmrm0`. Elsewhere this compiles, and finds no TPM.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc;

use fastatp_core::crypto::{sha256, CryptoError, Curve, PublicKey};
use thiserror::Error;
use tpm2_protocol::basic::TpmHandle;
use tpm2_protocol::constant::TPM_MAX_COMMAND_SIZE;
use tpm2_protocol::data::{
    Tpm2bData, Tpm2bDigest, Tpm2bPrivate, Tpm2bPublic, Tpm2bSensitiveCreate, TpmAlgId, TpmEccCurve,
    TpmRc, TpmRcBase, TpmRh, TpmSt, TpmaObject, TpmlPcrSelection, TpmsAuthCommand, TpmsEccParms,
    TpmsEccPoint, TpmsSchemeHash, TpmtEccScheme, TpmtPublic, TpmtSigScheme, TpmtSymDefObject,
    TpmtTkHashcheck, TpmuAsymScheme, TpmuPublicId, TpmuPublicParms, TpmuSignature, TpmuSymKeyBits,
    TpmuSymMode,
};
use tpm2_protocol::frame::{
    tpm_marshal_command, TpmCreateCommand, TpmCreatePrimaryCommand, TpmCreatePrimaryResponse,
    TpmCreateResponse, TpmFlushContextCommand, TpmFlushContextResponse, TpmFrame, TpmLoadCommand,
    TpmLoadResponse, TpmResponse, TpmSignCommand, TpmSignResponse, TpmUnmarshalBody,
};
use tpm2_protocol::{TpmMarshal, TpmUnmarshal, TpmWriter};

use crate::durable;
use crate::signer::{BoxFuture, HardwareSigner};

/// Where Linux shares the TPM between programs.
const DEVICE: &str = "/dev/tpmrm0";

/// The one curve that atproto and every TPM 2.0 have.
const TPM_CURVE: Curve = Curve::P256;

/// What a key's file begins with.
const MAGIC: &[u8] = b"fastatp tpm key 1\n";

/// Why there is no [`TpmKey`].
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum TpmError {
    /// This machine has no TPM, or it is turned off in the firmware.
    #[error("there is no TPM at {}: this machine has none, or it is off in the firmware's settings", .device.display())]
    NoTpm {
        /// Where it was looked for.
        device: PathBuf,
    },
    /// There is a TPM, and this user may not open it.
    #[error("this user may not use the TPM at {}{}", .device.display(), let_in(.group.as_deref()))]
    NotAllowed {
        /// Where the TPM is.
        device: PathBuf,
        /// The group whose members may open it, when one may.
        group: Option<String>,
    },
    /// The key in the file was made by another TPM, or by this one before it
    /// was cleared. No new key is made in its place: that would be another
    /// identity.
    #[error("{} holds a key this TPM cannot use: another TPM made it, or this one was cleared since", .path.display())]
    NotThisTpm {
        /// The key's file.
        path: PathBuf,
    },
    /// The file does not hold a key that [`TpmKey::kept_in`] wrote.
    #[error("{} does not hold a TPM key", .path.display())]
    NotAKey {
        /// The file.
        path: PathBuf,
    },
    /// The TPM refused a command, or answered with something else.
    #[error("the TPM would not {doing}: {why}")]
    Refused {
        /// What it was asked to do.
        doing: &'static str,
        /// What it said.
        why: String,
    },
    /// The file or the device could not be read or written.
    #[error("{}: {error}", .path.display())]
    Io {
        /// Which of them.
        path: PathBuf,
        /// What went wrong.
        #[source]
        error: io::Error,
    },
}

/// What to do about a TPM this user may not open. A restart, and not a new
/// login: a desktop's `systemd --user` can outlive a logout, and what it
/// starts has the groups it was started with.
fn let_in(group: Option<&str>) -> String {
    match group {
        Some(group) => format!(
            ": members of the group `{group}` may. Run `sudo usermod -aG {group} \"$USER\"`, \
             then restart this computer"
        ),
        None => ": its administrator decides who may".to_owned(),
    }
}

fn io_at(path: &Path) -> impl FnOnce(io::Error) -> TpmError + '_ {
    move |error| TpmError::Io {
        path: path.to_owned(),
        error,
    }
}

/// A P-256 signing key that was made in a TPM and never leaves it. Hand it to
/// [`Signer::hardware`](crate::crypto::Signer::hardware).
///
/// See [the module](self) for what it protects from and what it does not.
pub struct TpmKey {
    public: PublicKey,
    /// To the thread that holds the TPM open. It ends when this is dropped.
    asks: mpsc::Sender<Ask>,
}

/// A digest to sign, and where its signature goes.
type Ask = ([u8; 32], async_channel::Sender<Result<Vec<u8>, TpmError>>);

impl TpmKey {
    /// The key kept in the file at `path`, made there first if there is no
    /// such file. Its folder is there already.
    ///
    /// The file is the key as its TPM encrypted it: only that TPM can use it,
    /// and losing it loses the key. It is never written over. Talking to the
    /// TPM takes up to a few seconds here, once; after that [`TpmKey`] signs
    /// on a thread of its own, so a peer goes on while the chip works.
    pub fn kept_in(path: impl AsRef<Path>) -> Result<TpmKey, TpmError> {
        TpmKey::on(DEVICE, path)
    }

    /// As [`kept_in`](TpmKey::kept_in), with the TPM at `device` and not the
    /// machine's own at `/dev/tpmrm0`: another device, or the Unix socket of a
    /// software TPM, to try this where there is no chip.
    pub fn on(device: impl AsRef<Path>, path: impl AsRef<Path>) -> Result<TpmKey, TpmError> {
        let (device, path) = (device.as_ref().to_owned(), path.as_ref());
        let mut tpm = Tpm::open(&device)?;
        let kept = match read_kept(path)? {
            Some(kept) => kept,
            None => {
                let made = tpm.under_parent(Tpm::make_key)?;
                match durable::keep_new(path, &made.written()?, durable::Readable::Owner) {
                    Ok(()) => made,
                    // another start of this program was first: its key is the one
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                        read_kept(path)?.ok_or_else(|| io_at(path)(error))?
                    }
                    Err(error) => return Err(io_at(path)(error)),
                }
            }
        };
        let public = kept.public_key().ok_or_else(|| TpmError::NotAKey {
            path: path.to_owned(),
        })?;
        let key = tpm.under_parent(|tpm, parent| {
            tpm.load(parent, &kept).map_err(|refused| match refused {
                Refused::Status(rc) if rc.base() == TpmRcBase::Integrity => TpmError::NotThisTpm {
                    path: path.to_owned(),
                },
                refused => refused.while_asked_to("load the key"),
            })
        })?;

        let (asks, asked) = mpsc::channel::<Ask>();
        std::thread::Builder::new()
            .name("fastatp-tpm".to_owned())
            .spawn(move || {
                let mut open = Some(Loaded { tpm, key });
                while let Ok((digest, answer)) = asked.recv() {
                    // whoever asked may have stopped waiting
                    let _ = answer.try_send(sign(&mut open, &device, &kept, digest));
                }
            })
            .map_err(io_at(path))?;
        Ok(TpmKey { public, asks })
    }
}

impl std::fmt::Debug for TpmKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let did = fastatp_core::crypto::encode_did_key(&self.public);
        write!(f, "TpmKey({did})")
    }
}

impl HardwareSigner for TpmKey {
    fn public_key(&self) -> PublicKey {
        self.public.clone()
    }

    fn sign<'a>(&'a self, message: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, CryptoError>> {
        let (answer, answered) = async_channel::bounded(1);
        let asked = self.asks.send((sha256(message), answer));
        Box::pin(async move {
            let stopped = || CryptoError::SigningFailed("the TPM's thread has ended".to_owned());
            asked.map_err(|_| stopped())?;
            let signature = answered.recv().await.map_err(|_| stopped())?;
            signature.map_err(|refused| CryptoError::SigningFailed(refused.to_string()))
        })
    }
}

/// Sign with the key that is loaded. A machine that slept can have lost it
/// from the chip, so a failure is answered by loading it once more from what
/// the file held.
fn sign(
    open: &mut Option<Loaded>,
    device: &Path,
    kept: &Kept,
    digest: [u8; 32],
) -> Result<Vec<u8>, TpmError> {
    if let Some(loaded) = open {
        if let Ok(signature) = loaded.tpm.sign(loaded.key, digest) {
            return Ok(signature);
        }
    }
    *open = None; // closed before it is opened again
    let mut tpm = Tpm::open(device)?;
    let key = tpm.under_parent(|tpm, parent| {
        tpm.load(parent, kept)
            .map_err(|refused| refused.while_asked_to("load the key"))
    })?;
    let loaded = open.insert(Loaded { tpm, key });
    let signature = loaded.tpm.sign(loaded.key, digest);
    signature.map_err(|refused| refused.while_asked_to("sign"))
}

/// A TPM held open with the key in it. The key is taken out of it at the end.
struct Loaded {
    tpm: Tpm,
    key: TpmHandle,
}

impl Drop for Loaded {
    fn drop(&mut self) {
        self.tpm.flush(self.key);
    }
}

/// A key as its TPM gave it: the public half, and the private half encrypted.
struct Kept {
    public: Tpm2bPublic,
    private: Tpm2bPrivate,
}

impl Kept {
    /// What its file holds.
    fn written(&self) -> Result<Vec<u8>, TpmError> {
        let mut room = [0; TPM_MAX_COMMAND_SIZE];
        let mut writer = TpmWriter::new(&mut room);
        self.public
            .marshal(&mut writer)
            .and_then(|()| self.private.marshal(&mut writer))
            .map_err(|error| Refused::Garbled(error.to_string()).while_asked_to("make a key"))?;
        Ok([MAGIC, writer.as_bytes()].concat())
    }

    fn read(written: &[u8]) -> Option<Kept> {
        let (public, rest) = Tpm2bPublic::unmarshal(written.strip_prefix(MAGIC)?).ok()?;
        let (private, rest) = Tpm2bPrivate::unmarshal(rest).ok()?;
        rest.is_empty().then_some(Kept { public, private })
    }

    fn public_key(&self) -> Option<PublicKey> {
        let TpmuPublicId::Ecc(point) = &self.public.unique else {
            return None;
        };
        let point = [&[4][..], &padded(&point.x)?, &padded(&point.y)?].concat();
        PublicKey::from_sec1(TPM_CURVE, &point).ok()
    }
}

/// A number of 32 bytes, as a TPM that drops leading zeros may not give it.
fn padded(number: &[u8]) -> Option<[u8; 32]> {
    let mut whole = [0; 32];
    whole
        .get_mut(32_usize.checked_sub(number.len())?..)?
        .copy_from_slice(number);
    Some(whole)
}

fn read_kept(path: &Path) -> Result<Option<Kept>, TpmError> {
    match fs::read(path) {
        Ok(written) => match Kept::read(&written) {
            Some(kept) => Ok(Some(kept)),
            None => Err(TpmError::NotAKey {
                path: path.to_owned(),
            }),
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(io_at(path)(error)),
    }
}

/// Why a command was not carried out.
enum Refused {
    /// The TPM said so.
    Status(TpmRc),
    /// It could not be reached.
    Lost(io::Error),
    /// What was sent or answered is not a TPM's message.
    Garbled(String),
}

impl Refused {
    fn while_asked_to(self, doing: &'static str) -> TpmError {
        let why = match self {
            Refused::Status(rc)
                if matches!(rc.base(), TpmRcBase::BadAuth | TpmRcBase::AuthFail) =>
            {
                format!("an owner password is set on it, which FastATP does not ask for ({rc})")
            }
            Refused::Status(rc) => rc.to_string(),
            Refused::Lost(error) => error.to_string(),
            Refused::Garbled(why) => why,
        };
        TpmError::Refused { doing, why }
    }
}

trait Line: Read + Write + Send {}
impl<T: Read + Write + Send> Line for T {}

/// An open TPM, and the commands a signing key takes.
struct Tpm {
    line: Box<dyn Line>,
}

impl Tpm {
    fn open(device: &Path) -> Result<Tpm, TpmError> {
        let line = open_line(device).map_err(|error| match error.kind() {
            io::ErrorKind::NotFound => TpmError::NoTpm {
                device: device.to_owned(),
            },
            io::ErrorKind::PermissionDenied => TpmError::NotAllowed {
                device: device.to_owned(),
                group: group_let_in(device),
            },
            _ => io_at(device)(error),
        })?;
        Ok(Tpm { line })
    }

    /// Do `work` with the parent in the TPM, and take it out again however
    /// that ends: a software TPM keeps what a closed connection leaves in it.
    fn under_parent<T>(
        &mut self,
        work: impl FnOnce(&mut Tpm, TpmHandle) -> Result<T, TpmError>,
    ) -> Result<T, TpmError> {
        let parent = self.make_parent()?;
        let done = work(self, parent);
        self.flush(parent);
        done
    }

    /// The key other keys are encrypted under. The TPM derives the same one
    /// each time, from a secret of its own, so it is kept nowhere.
    fn make_parent(&mut self) -> Result<TpmHandle, TpmError> {
        let command = TpmCreatePrimaryCommand {
            handles: [TpmHandle::from(TpmRh::Owner.value())],
            in_sensitive: Tpm2bSensitiveCreate::default(),
            in_public: storage_key().into(),
            outside_info: Tpm2bData::default(),
            creation_pcr: TpmlPcrSelection::default(),
        };
        let made: Result<TpmCreatePrimaryResponse, _> = self.ask(&command, true);
        let made = made.map_err(|refused| refused.while_asked_to("derive its storage key"))?;
        Ok(made.handles[0])
    }

    fn make_key(&mut self, parent: TpmHandle) -> Result<Kept, TpmError> {
        let command = TpmCreateCommand {
            handles: [parent],
            in_sensitive: Tpm2bSensitiveCreate::default(),
            in_public: signing_key().into(),
            outside_info: Tpm2bData::default(),
            creation_pcr: TpmlPcrSelection::default(),
        };
        let made: Result<TpmCreateResponse, _> = self.ask(&command, true);
        let made = made.map_err(|refused| refused.while_asked_to("make a key"))?;
        Ok(Kept {
            public: made.out_public,
            private: made.out_private,
        })
    }

    fn load(&mut self, parent: TpmHandle, kept: &Kept) -> Result<TpmHandle, Refused> {
        let command = TpmLoadCommand {
            handles: [parent],
            in_private: kept.private.clone(),
            in_public: kept.public.clone(),
        };
        let loaded: TpmLoadResponse = self.ask(&command, true)?;
        Ok(loaded.handles[0])
    }

    /// The signature over `digest`, as `r` and `s`.
    fn sign(&mut self, key: TpmHandle, digest: [u8; 32]) -> Result<Vec<u8>, Refused> {
        let garbled = |what: &str| Refused::Garbled(what.to_owned());
        let command = TpmSignCommand {
            handles: [key],
            digest: Tpm2bDigest::try_from(&digest[..]).map_err(|_| garbled("no such digest"))?,
            // the key names its own scheme
            in_scheme: TpmtSigScheme::default(),
            // "this digest was not made in the TPM"
            validation: TpmtTkHashcheck {
                tag: TpmSt::HashCheck,
                hierarchy: TpmRh::Null,
                digest: Tpm2bDigest::default(),
            },
        };
        let signed: TpmSignResponse = self.ask(&command, true)?;
        let TpmuSignature::Ecdsa(signature) = signed.signature.signature else {
            return Err(garbled("it gave a signature that is not ECDSA"));
        };
        let (r, s) = (
            padded(&signature.signature_r),
            padded(&signature.signature_s),
        );
        match (r, s) {
            (Some(r), Some(s)) => Ok([r, s].concat()),
            _ => Err(garbled("it gave a signature that is too long")),
        }
    }

    /// Take a key out of the TPM, which has room for a few. One that stays is
    /// dropped by the kernel when this closes.
    fn flush(&mut self, key: TpmHandle) {
        let command = TpmFlushContextCommand {
            handles: [],
            flush_handle: key,
        };
        let _: Result<TpmFlushContextResponse, _> = self.ask(&command, false);
    }

    /// Send `command` and read its answer. `authorized` adds the empty password
    /// every key here has: what guards a key is who may open the TPM and who
    /// has the file.
    fn ask<C: TpmFrame, R: TpmUnmarshalBody>(
        &mut self,
        command: &C,
        authorized: bool,
    ) -> Result<R, Refused> {
        let garbled = |error: tpm2_protocol::TpmError| Refused::Garbled(error.to_string());
        let empty = [TpmsAuthCommand {
            session_handle: TpmHandle::from(TpmRh::Pw.value()),
            ..TpmsAuthCommand::default()
        }];
        let (tag, sessions) = match authorized {
            true => (TpmSt::Sessions, &empty[..]),
            false => (TpmSt::NoSessions, &[][..]),
        };
        let mut room = [0; TPM_MAX_COMMAND_SIZE];
        let mut writer = TpmWriter::new(&mut room);
        tpm_marshal_command(command, tag, sessions, &mut writer).map_err(garbled)?;
        // a command is one write, and the kernel hands an answer to one read
        self.line
            .write_all(writer.as_bytes())
            .map_err(Refused::Lost)?;

        let mut answer = [0; TPM_MAX_COMMAND_SIZE];
        let mut have = 0;
        let whole = loop {
            let read = self.line.read(&mut answer[have..]).map_err(Refused::Lost)?;
            if read == 0 {
                return Err(Refused::Lost(io::ErrorKind::UnexpectedEof.into()));
            }
            have += read;
            // the tag, and then how long the answer is
            if let Some(length) = answer[..have].get(2..6) {
                let length = u32::from_be_bytes([length[0], length[1], length[2], length[3]]);
                if have as u64 >= u64::from(length) {
                    break &answer[..have];
                }
            }
        };
        let answer = TpmResponse::cast(whole).map_err(garbled)?;
        let status = answer.rc().map_err(garbled)?;
        if status.value() != 0 {
            return Err(Refused::Status(status));
        }
        answer.validate(command.cc()).map_err(garbled)?;
        answer.unmarshal().map_err(garbled)
    }
}

fn open_line(device: &Path) -> io::Result<Box<dyn Line>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        if fs::metadata(device)?.file_type().is_socket() {
            return Ok(Box::new(std::os::unix::net::UnixStream::connect(device)?));
        }
    }
    let file: File = fs::OpenOptions::new().read(true).write(true).open(device)?;
    Ok(Box::new(file))
}

/// The group that may open `device`, by name.
fn group_let_in(device: &Path) -> Option<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let about = fs::metadata(device).ok()?;
        if about.mode() & 0o060 != 0o060 || about.gid() == 0 {
            return None;
        }
        let groups = fs::read_to_string("/etc/group").ok()?;
        groups.lines().find_map(|line| {
            let mut fields = line.split(':');
            let name = fields.next()?;
            (fields.nth(1)?.parse() == Ok(about.gid())).then(|| name.to_owned())
        })
    }
    #[cfg(not(unix))]
    {
        let _ = device;
        None
    }
}

/// A P-256 key of this TPM's own: it made the private half, which goes to no
/// other TPM and no other parent, and wrong guesses at a password elsewhere
/// do not lock it.
fn p256(
    attributes: TpmaObject,
    symmetric: TpmtSymDefObject,
    scheme: TpmtEccScheme,
    unique: TpmsEccPoint,
) -> TpmtPublic {
    TpmtPublic {
        object_type: TpmAlgId::Ecc,
        name_alg: TpmAlgId::Sha256,
        object_attributes: attributes
            | TpmaObject::FIXED_TPM
            | TpmaObject::FIXED_PARENT
            | TpmaObject::SENSITIVE_DATA_ORIGIN
            | TpmaObject::USER_WITH_AUTH
            | TpmaObject::NO_DA,
        auth_policy: Tpm2bDigest::default(),
        parameters: TpmuPublicParms::Ecc(TpmsEccParms {
            symmetric,
            scheme,
            curve_id: TpmEccCurve::NistP256,
            ..TpmsEccParms::default()
        }),
        unique: TpmuPublicId::Ecc(unique),
    }
}

/// The parent: it encrypts other keys and does nothing else.
fn storage_key() -> TpmtPublic {
    let aes = TpmtSymDefObject {
        algorithm: TpmAlgId::Aes,
        key_bits: TpmuSymKeyBits::Aes(128.into()),
        mode: TpmuSymMode::Aes(TpmAlgId::Cfb),
    };
    p256(
        TpmaObject::RESTRICTED | TpmaObject::DECRYPT,
        aes,
        TpmtEccScheme::default(),
        TpmsEccPoint::default(),
    )
}

/// The pen: it signs with ECDSA over SHA-256 and does nothing else.
fn signing_key() -> TpmtPublic {
    let ecdsa = TpmtEccScheme {
        scheme: TpmAlgId::Ecdsa,
        details: TpmuAsymScheme::Hash(TpmsSchemeHash {
            hash_alg: TpmAlgId::Sha256,
        }),
    };
    p256(
        TpmaObject::SIGN_ENCRYPT,
        TpmtSymDefObject::default(),
        ecdsa,
        TpmsEccPoint::default(),
    )
}
