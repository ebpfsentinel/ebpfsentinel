//! TPM attestation: the measurement log, the PCR it is extended into, and
//! the quote a verifier reads both from.
//!
//! The warden alone writes the measurement log and alone speaks to the TPM,
//! through the kernel resource manager (`/dev/tpmrm0`, opened before the
//! warden confines itself; the raw `/dev/tpm0` is never opened). Every line
//! is written, synced, then its SHA-256 (newline excluded) is extended into
//! the configured PCR, so a line is never extended without being in the
//! file. The agent asks for `load` and `outcome` lines; the warden writes
//! `start`, `resume`, `guard` and `full` itself.
//!
//! The attestation key is an endorsement-hierarchy primary created at
//! start: derived from the endorsement seed, it is the same key at every
//! start, so no persistent handle is made. The endorsement key is read from
//! its persistent handle, or created from the TCG low-range template when
//! none is there, at the first enrolment. Both are transient objects of the
//! warden's connection to the resource manager, which flushes them when the
//! warden exits.
//!
//! Nothing here blocks enforcement: a TPM that is absent, failing or full
//! leaves the agent loading, and the status says why.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock};

use ebpfsentinel_tpm::attest::TpmsAttest;
use ebpfsentinel_tpm::commands::{Object, Stream, Tpm, Transport, handle};
use ebpfsentinel_tpm::marshal::{ResponseCode, rc};
use ebpfsentinel_tpm::measurement_log::{self as mlog, Continuation, Entry, GuardState, Line};
use ebpfsentinel_tpm::public::{self, PublicKey};
use ebpfsentinel_tpm::{ALLOWED_PCRS, Error as TpmError, ima};
use ebpfsentinel_warden_proto::{
    Command, EkTemplate, ImaPage, LoadGuard, LoadOutcome, Response, TPM_IMA_PAGE_MAX,
    TPM_NONCE_LEN, TpmEnrolmentReply, TpmEvent, TpmQuoteReply, TpmStatus,
};

use crate::load_guard;
use crate::policy::TpmFence;

/// Where the measurement log is written unless `--tpm-log-dir` names
/// another directory.
pub const DEFAULT_LOG_DIR: &str = "/run/ebpfsentinel-tpm";

/// The largest firmware or systemd log a quote carries: both are a few
/// kilobytes on any real host, and a quote at its largest must still fit a
/// frame.
const SIDE_LOG_MAX: u64 = 2 << 20;

/// What a TPM refusal means when it is an authorisation failure on the
/// endorsement hierarchy.
const ENDORSEMENT_AUTH_REQUIRED: &str = "endorsement_auth_required: the endorsement hierarchy \
     has a password, and the warden never guesses one";

/// Where a quote's side logs and the boot identifier are read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sources {
    /// `/proc/sys/kernel/random/boot_id`.
    pub boot_id: PathBuf,
    /// The firmware's TCG event log.
    pub uefi_log: PathBuf,
    /// systemd's `tpm2-measure.log`.
    pub systemd_log: PathBuf,
    /// The IMA list, binary format.
    pub ima_log: PathBuf,
    /// The executable this warden runs, looked for in the IMA list.
    pub executable: PathBuf,
}

impl Sources {
    /// The host's.
    #[must_use]
    pub fn host() -> Self {
        Self {
            boot_id: PathBuf::from("/proc/sys/kernel/random/boot_id"),
            uefi_log: PathBuf::from("/sys/kernel/security/tpm0/binary_bios_measurements"),
            systemd_log: PathBuf::from("/run/log/systemd/tpm2-measure.log"),
            ima_log: PathBuf::from("/sys/kernel/security/ima/binary_runtime_measurements"),
            executable: PathBuf::from("/proc/self/exe"),
        }
    }
}

/// The measurement log file as this warden writes it.
pub struct MeasurementLog {
    path: PathBuf,
    file: File,
    len: u64,
    next_seq: u64,
    full: bool,
}

impl MeasurementLog {
    /// Open the log in `dir` for the boot `boot_id`: a log of this boot is
    /// appended to, any other is truncated. The directory is made `0700`
    /// and the file `0600`.
    ///
    /// # Errors
    ///
    /// The directory or the file cannot be made or read, or the log found
    /// is not one this warden can go on with: it is then left as it is.
    pub fn open(dir: &Path, boot_id: &str) -> Result<(Self, Continuation), String> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| format!("make {}: {e}", dir.display()))?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("restrict {}: {e}", dir.display()))?;
        let path = dir.join(mlog::FILE_NAME);
        let existing = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(format!("read {}: {e}", path.display())),
        };
        let continuation = mlog::continuation(&existing, boot_id)
            .map_err(|e| format!("{}: {e}; it is left as it is", path.display()))?;
        let mut options = OpenOptions::new();
        options.create(true).mode(0o600);
        let (len, next_seq, full) = match continuation {
            Continuation::Start => {
                options.write(true).truncate(true);
                (0, 0, false)
            }
            Continuation::Resume { next_seq, full } => {
                options.append(true);
                (existing.len() as u64, next_seq, full)
            }
        };
        let file = options
            .open(&path)
            .map_err(|e| format!("open {}: {e}", path.display()))?;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("restrict {}: {e}", path.display()))?;
        Ok((
            Self {
                path,
                file,
                len,
                next_seq,
                full,
            },
            continuation,
        ))
    }

    /// The path of the file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The bytes of the next line, numbered, without its newline.
    fn encode(&self, entry: Entry) -> Result<(u64, Vec<u8>), String> {
        let seq = self.next_seq;
        let bytes = Line::now(seq, entry)
            .to_bytes()
            .map_err(|e| e.to_string())?;
        Ok((seq, bytes))
    }

    /// Append `bytes` and its newline, then sync, before anything is
    /// extended.
    fn write(&mut self, seq: u64, bytes: &[u8]) -> Result<(), String> {
        let mut line = Vec::with_capacity(bytes.len() + 1);
        line.extend_from_slice(bytes);
        line.push(b'\n');
        self.file
            .write_all(&line)
            .and_then(|()| self.file.sync_data())
            .map_err(|e| format!("write {}: {e}", self.path.display()))?;
        self.len += line.len() as u64;
        self.next_seq = seq + 1;
        Ok(())
    }
}

/// The endorsement key a verifier enrols the node with.
struct Ek {
    object: Object,
    template: EkTemplate,
    certificate: Option<Vec<u8>>,
}

/// A TPM the warden speaks to, and the log it extends into it.
pub struct Node<T> {
    tpm: Tpm<T>,
    pcr: u8,
    ak: Object,
    ek: Option<Ek>,
    log: MeasurementLog,
    /// The guard state the last `guard` line wrote.
    last_guard: Option<(GuardState, Option<String>)>,
    boot_id: String,
    sources: Sources,
    /// IMA's list holds this warden's executable, read once at start.
    executable_in_ima: bool,
}

impl<T: Transport> Node<T> {
    /// Speak to the TPM over `transport`: create the attestation key, open
    /// the log in `log_dir`, and write `start` or `resume`.
    ///
    /// # Errors
    ///
    /// The PCR is not one the warden may extend, the boot identifier is
    /// unreadable, the TPM refused, or the log cannot be opened.
    pub fn open(transport: T, pcr: u8, log_dir: &Path, sources: Sources) -> Result<Self, String> {
        if !ALLOWED_PCRS.contains(&pcr) {
            return Err(format!(
                "PCR {pcr} is not one the warden may extend (allowed: {ALLOWED_PCRS:?})"
            ));
        }
        let boot_id = fs::read_to_string(&sources.boot_id)
            .map_err(|e| format!("read {}: {e}", sources.boot_id.display()))?
            .trim()
            .to_owned();
        let mut tpm = Tpm::new(transport);
        let ak = tpm
            .create_primary(handle::RH_ENDORSEMENT, &public::ak_template())
            .map_err(|e| describe("create the attestation key", &e))?;
        let (log, continuation) = MeasurementLog::open(log_dir, &boot_id)?;
        let executable_in_ima = executable_measured(&sources);
        let mut node = Self {
            tpm,
            pcr,
            ak,
            ek: None,
            log,
            last_guard: None,
            boot_id,
            sources,
            executable_in_ima,
        };
        let opening = match continuation {
            Continuation::Start => Entry::Start {
                boot_id: node.boot_id.clone(),
                tpm_reset_count: node.reset_count()?,
                pcr,
                warden_version: env!("CARGO_PKG_VERSION").to_owned(),
            },
            Continuation::Resume { .. } => Entry::Resume {
                boot_id: node.boot_id.clone(),
                warden_version: env!("CARGO_PKG_VERSION").to_owned(),
            },
        };
        node.record(opening)?;
        Ok(node)
    }

    /// Whether quotes are answered and loads measured.
    #[must_use]
    pub fn status(&self) -> TpmStatus {
        TpmStatus::Ready {
            pcr: self.pcr,
            log_full: self.log.full,
            executable_in_ima: self.executable_in_ima,
        }
    }

    /// The TPM's reset count, as a quote's clock info carries it: read from
    /// a quote over no PCR with no nonce.
    fn reset_count(&mut self) -> Result<u32, String> {
        let quoted = self
            .tpm
            .quote(self.ak.handle, &[], &[])
            .map_err(|e| format!("read the reset count: {e}"))?;
        TpmsAttest::parse(&quoted.attest)
            .map(|attest| attest.clock_info.reset_count)
            .map_err(|e| format!("read the reset count: {e}"))
    }

    /// Write `entry` and extend it, or the `full` line when it does not fit.
    /// `None` when the log is full. An error leaves the log and the PCR
    /// disagreeing, or possibly so: the caller stops measuring.
    fn record(&mut self, entry: Entry) -> Result<Option<u64>, String> {
        if self.log.full {
            return Ok(None);
        }
        let (seq, bytes) = self.log.encode(entry)?;
        if mlog::fits(self.log.len, bytes.len()) {
            self.commit(seq, &bytes)?;
            return Ok(Some(seq));
        }
        let (seq, bytes) = self.log.encode(Entry::Full {
            cap_bytes: mlog::CAP_BYTES,
        })?;
        self.commit(seq, &bytes)?;
        self.log.full = true;
        Ok(None)
    }

    fn commit(&mut self, seq: u64, bytes: &[u8]) -> Result<(), String> {
        self.log.write(seq, bytes)?;
        self.tpm
            .pcr_extend(self.pcr, &mlog::line_digest(bytes))
            .map_err(|e| {
                format!(
                    "extend PCR {} with line {seq}: {e}; the log and the PCR no longer agree in this boot",
                    self.pcr
                )
            })
    }

    /// A `guard` line, when the state differs from the last one written.
    fn guard(&mut self, state: GuardState, reason: Option<String>) -> Result<(), String> {
        let now = (state, reason);
        if self.last_guard.as_ref() == Some(&now) {
            return Ok(());
        }
        let (state, reason) = now.clone();
        self.record(Entry::Guard { state, reason })?;
        self.last_guard = Some(now);
        Ok(())
    }

    /// Answer [`Command::TpmMeasure`]. The outer error is a log or PCR
    /// failure; a malformed request is answered with an error.
    fn measure(&mut self, event: &TpmEvent) -> Result<Response, String> {
        let entry = match event {
            TpmEvent::Load {
                object,
                object_sha256,
                program,
                signed,
            } => Entry::Load {
                object: object.clone(),
                object_sha256: *object_sha256,
                program: program.clone(),
                signed: *signed,
            },
            TpmEvent::Outcome {
                of_seq,
                outcome,
                errno,
            } => {
                if *of_seq >= self.log.next_seq {
                    return Ok(Response::Error {
                        message: format!("outcome of line {of_seq}, which is not written yet"),
                    });
                }
                Entry::Outcome {
                    of_seq: *of_seq,
                    outcome: match outcome {
                        LoadOutcome::Loaded => mlog::Outcome::Loaded,
                        LoadOutcome::Refused => mlog::Outcome::Refused,
                        LoadOutcome::Failed => mlog::Outcome::Failed,
                    },
                    errno: *errno,
                }
            }
        };
        Ok(match self.record(entry)? {
            Some(seq) => Response::TpmMeasured { seq },
            None => Response::TpmStatus {
                status: self.status(),
            },
        })
    }

    /// The quote and the measurement log, read under the TPM lock; the
    /// other logs are read by [`QuoteParts::finish`] once it is released.
    fn quote(&mut self, nonce: &[u8], ima_from: u64) -> Result<QuoteParts, String> {
        if nonce.len() != TPM_NONCE_LEN {
            return Err(format!(
                "a quote nonce is {TPM_NONCE_LEN} bytes, not {}",
                nonce.len()
            ));
        }
        let pcrs = ebpfsentinel_tpm::quoted_pcrs(self.pcr);
        let quoted = self
            .tpm
            .quote(self.ak.handle, nonce, &pcrs)
            .map_err(|e| format!("quote: {e}"))?;
        let pcr_values = self
            .tpm
            .pcr_read(&pcrs)
            .map_err(|e| format!("read the quoted PCRs: {e}"))?;
        let measurement_log = read_capped(self.log.path(), mlog::CAP_BYTES)?;
        Ok(QuoteParts {
            attest: quoted.attest,
            signature: quoted.signature,
            ak_public: self.ak.public.as_bytes().to_vec(),
            pcr: self.pcr,
            pcr_values,
            measurement_log,
            boot_id: self.boot_id.clone(),
            sources: self.sources.clone(),
            ima_from,
        })
    }

    /// The endorsement key, found or made at the first call.
    fn ek(&mut self) -> Result<&Ek, String> {
        if self.ek.is_none() {
            let ek = self.find_ek()?;
            self.ek = Some(ek);
        }
        self.ek
            .as_ref()
            .ok_or_else(|| "the endorsement key was not kept".to_owned())
    }

    fn find_ek(&mut self) -> Result<Ek, String> {
        for (persistent, cert_index) in [
            (handle::EK_RSA_PERSISTENT, handle::EK_CERT_RSA_NV),
            (handle::EK_ECC_PERSISTENT, handle::EK_CERT_ECC_NV),
        ] {
            match self.tpm.read_public(persistent) {
                Ok(object) => {
                    let template = low_range_template(&object.public).map_err(|why| {
                        format!("the endorsement key at 0x{persistent:08x} {why}")
                    })?;
                    let certificate = self.nv_certificate(cert_index);
                    return Ok(Ek {
                        object,
                        template,
                        certificate,
                    });
                }
                Err(e) if e.response_code().is_some_and(|code| code.is(rc::HANDLE)) => {}
                Err(e) => {
                    return Err(format!(
                        "read the endorsement key at 0x{persistent:08x}: {e}"
                    ));
                }
            }
        }
        // None persisted: the TCG L-1 template, kept transient. Its key is
        // the one an L-1 certificate names.
        let object = self
            .tpm
            .create_primary(handle::RH_ENDORSEMENT, &public::ek_rsa_template())
            .map_err(|e| describe("create the endorsement key", &e))?;
        let certificate = self.nv_certificate(handle::EK_CERT_RSA_NV);
        Ok(Ek {
            object,
            template: EkTemplate::RsaL1,
            certificate,
        })
    }

    /// The certificate in NV `index`, `None` when the TPM holds none there
    /// or it cannot be read.
    fn nv_certificate(&mut self, index: u32) -> Option<Vec<u8>> {
        let nv = self.tpm.nv_read_public(index).ok()?;
        match self.tpm.nv_read(&nv) {
            Ok(der) => Some(der),
            Err(e) => {
                eprintln!("{} EK certificate at 0x{index:08x} unreadable: {e}", tag());
                None
            }
        }
    }

    fn enrolment(&mut self) -> Result<TpmEnrolmentReply, String> {
        let ak_public = self.ak.public.as_bytes().to_vec();
        let ak_name = self.ak.name.clone();
        let ek = self.ek()?;
        Ok(TpmEnrolmentReply {
            ak_public,
            ak_name,
            ek_public: ek.object.public.as_bytes().to_vec(),
            ek_certificate: ek.certificate.clone(),
            ek_template: ek.template,
        })
    }

    fn activate(
        &mut self,
        credential_blob: &[u8],
        encrypted_secret: &[u8],
    ) -> Result<Vec<u8>, String> {
        let ek = self.ek()?.object.handle;
        self.tpm
            .activate_credential_with_ek(self.ak.handle, ek, credential_blob, encrypted_secret)
            .map_err(|e| describe("activate the credential", &e))
    }
}

/// Which low-range template the endorsement key `public` follows, or why
/// it follows none the warden reads.
fn low_range_template(public: &public::TpmtPublic) -> Result<EkTemplate, String> {
    if public.auth_policy != public::EK_POLICY_A_SHA256 {
        return Err(
            "does not carry the TCG policy A: high-range templates are not supported".to_owned(),
        );
    }
    match &public.key {
        PublicKey::Rsa { key_bits: 2048, .. } => Ok(EkTemplate::RsaL1),
        PublicKey::Ecc { curve, .. } if *curve == public::ECC_NIST_P256 => Ok(EkTemplate::EccL2),
        _ => Err("is neither RSA 2048 nor ECC NIST P-256".to_owned()),
    }
}

/// `what` failed with `e`, naming the endorsement password when that is why.
fn describe(what: &str, e: &TpmError) -> String {
    if e.response_code().is_some_and(ResponseCode::is_auth_failure) {
        format!("{what}: {ENDORSEMENT_AUTH_REQUIRED}")
    } else {
        format!("{what}: {e}")
    }
}

/// What a quote carries once the TPM lock is released.
pub struct QuoteParts {
    attest: Vec<u8>,
    signature: Vec<u8>,
    ak_public: Vec<u8>,
    pcr: u8,
    pcr_values: Vec<(u8, [u8; 32])>,
    measurement_log: Vec<u8>,
    boot_id: String,
    sources: Sources,
    ima_from: u64,
}

impl QuoteParts {
    /// Read the firmware log, the systemd log and a page of the IMA list,
    /// and answer.
    #[must_use]
    pub fn finish(self, guard: LoadGuard) -> Response {
        let uefi_log = read_optional(&self.sources.uefi_log);
        let systemd_log = read_optional(&self.sources.systemd_log);
        let ima_log = match ima_page(&self.sources.ima_log, self.ima_from, TPM_IMA_PAGE_MAX) {
            Ok(page) => page,
            Err(message) => return Response::Error { message },
        };
        Response::TpmQuote(Box::new(TpmQuoteReply {
            attest: self.attest,
            signature: self.signature,
            ak_public: self.ak_public,
            pcr: self.pcr,
            pcr_values: self.pcr_values,
            measurement_log: self.measurement_log,
            uefi_log,
            systemd_log,
            ima_log,
            guard,
            boot_id: self.boot_id,
        }))
    }
}

/// `path` whole, refused past `max` bytes.
fn read_capped(path: &Path, max: u64) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let mut bytes = Vec::new();
    file.take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if bytes.len() as u64 > max {
        return Err(format!("{} is over {max} bytes", path.display()));
    }
    Ok(bytes)
}

/// A side log, `None` when the host has none or it cannot be read whole.
fn read_optional(path: &Path) -> Option<Vec<u8>> {
    match read_capped(path, SIDE_LOG_MAX) {
        Ok(bytes) => Some(bytes),
        Err(_) if !path.exists() => None,
        Err(message) => {
            eprintln!("{} {message}: the quote carries no copy", tag());
            None
        }
    }
}

/// The whole entries of the IMA list at `path` from byte `from`, at most
/// `max` bytes. A host without IMA answers an empty page.
///
/// # Errors
///
/// The list cannot be read, or what is read at `from` is not an entry.
pub fn ima_page(path: &Path, from: u64, max: usize) -> Result<ImaPage, String> {
    let empty = ImaPage {
        from,
        next: from,
        truncated: false,
        bytes: Vec::new(),
    };
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(empty),
        Err(e) => return Err(format!("read {}: {e}", path.display())),
    };
    let mut bytes = Vec::new();
    file.seek(SeekFrom::Start(from))
        .and_then(|_| (&mut file).take(max as u64 + 1).read_to_end(&mut bytes))
        .map_err(|e| format!("read {} from byte {from}: {e}", path.display()))?;
    let more = bytes.len() > max;
    bytes.truncate(max);
    let (_, whole) =
        ima::parse_page(&bytes).map_err(|e| format!("{} at byte {from}: {e}", path.display()))?;
    // Nothing whole where there are bytes: `from` is not where an entry
    // starts, or the entry is larger than a page. Either way an empty page
    // would be asked for again from the same byte, forever.
    if whole == 0 && !bytes.is_empty() {
        return Err(format!(
            "{} at byte {from}: no whole entry within {max} bytes",
            path.display()
        ));
    }
    let truncated = more || whole < bytes.len();
    bytes.truncate(whole);
    Ok(ImaPage {
        from,
        next: from + whole as u64,
        truncated,
        bytes,
    })
}

/// Whether the IMA list at `path` holds an `ima-ng` entry whose SHA-256
/// file digest is `digest`, read page by page to its end.
///
/// # Errors
///
/// The list cannot be read or holds an entry that does not parse.
pub fn ima_holds(path: &Path, digest: &[u8; 32]) -> Result<bool, String> {
    let mut from = 0;
    loop {
        let page = ima_page(path, from, TPM_IMA_PAGE_MAX)?;
        let entries = ima::parse(&page.bytes).map_err(|e| format!("{}: {e}", path.display()))?;
        let found = entries.iter().any(|entry| {
            entry
                .file_digest
                .as_ref()
                .is_some_and(|(algorithm, bytes)| algorithm == "sha256" && bytes == digest)
        });
        if found {
            return Ok(true);
        }
        if !page.truncated || page.next == from {
            return Ok(false);
        }
        from = page.next;
    }
}

/// Whether IMA measured the executable `sources` names: its bytes hashed
/// here and found in the list. Anything unreadable answers no, which only
/// leaves the capability reported inactive.
fn executable_measured(sources: &Sources) -> bool {
    let Ok(bytes) = fs::read(&sources.executable) else {
        return false;
    };
    ima_holds(&sources.ima_log, &ebpfsentinel_tpm::sha256(&bytes)).unwrap_or(false)
}

/// The guard as a `guard` line writes it.
#[must_use]
pub fn guard_line(status: &load_guard::Status) -> (GuardState, Option<String>) {
    match status {
        load_guard::Status::Attached => (GuardState::Enforced, None),
        load_guard::Status::Ready => (
            GuardState::Absent,
            Some("not attached: the agent arms it after its start-up probes".to_owned()),
        ),
        load_guard::Status::Absent(reason) => (GuardState::Absent, Some(reason.clone())),
    }
}

/// The guard as a quote reports it: attached only when it is.
#[must_use]
pub fn guard_reported(status: &load_guard::Status) -> LoadGuard {
    match guard_line(status) {
        (GuardState::Enforced, _) => LoadGuard::Attached,
        (GuardState::Absent, reason) => LoadGuard::Absent {
            reason: reason.unwrap_or_default(),
        },
    }
}

/// TPM attestation as this warden runs it.
pub enum Attestation<T> {
    /// The policy does not turn it on.
    Disabled,
    /// Turned on, and not usable.
    Unavailable(String),
    /// Quotes answered, loads measured.
    Ready(Box<Node<T>>),
}

/// An answer, or a quote whose side logs are read once the lock is released.
pub enum Answer {
    /// The whole answer.
    Done(Response),
    /// A quote to finish.
    Quote(Box<QuoteParts>),
}

impl<T: Transport> Attestation<T> {
    /// The status [`Command::TpmStatus`] answers.
    #[must_use]
    pub fn status(&self) -> TpmStatus {
        match self {
            Self::Disabled => TpmStatus::Disabled,
            Self::Unavailable(reason) => TpmStatus::Unavailable {
                reason: reason.clone(),
            },
            Self::Ready(node) => node.status(),
        }
    }

    /// Answer a `Tpm` command. Any but the status, with the TPM not ready,
    /// is answered with the status.
    pub fn answer(&mut self, cmd: &Command) -> Answer {
        if matches!(cmd, Command::TpmStatus) {
            return Answer::Done(Response::TpmStatus {
                status: self.status(),
            });
        }
        let Self::Ready(node) = self else {
            return Answer::Done(Response::TpmStatus {
                status: self.status(),
            });
        };
        let measured = match cmd {
            Command::TpmMeasure { event } => node.measure(event),
            Command::TpmQuote { nonce, ima_from } => {
                return match node.quote(nonce, *ima_from) {
                    Ok(parts) => Answer::Quote(Box::new(parts)),
                    Err(message) => Answer::Done(Response::Error { message }),
                };
            }
            Command::TpmEnrolment => {
                return Answer::Done(match node.enrolment() {
                    Ok(reply) => Response::TpmEnrolment(Box::new(reply)),
                    Err(message) => Response::Error { message },
                });
            }
            Command::TpmActivateCredential {
                credential_blob,
                encrypted_secret,
            } => {
                return Answer::Done(match node.activate(credential_blob, encrypted_secret) {
                    Ok(secret) => Response::TpmActivated { secret },
                    Err(message) => Response::Error { message },
                });
            }
            _ => return Answer::Done(Response::Unimplemented),
        };
        Answer::Done(match measured {
            Ok(response) => response,
            Err(reason) => {
                self.fail(reason);
                Response::TpmStatus {
                    status: self.status(),
                }
            }
        })
    }

    /// Write a `guard` line for `status` when it changed.
    pub fn note_guard(&mut self, status: &load_guard::Status) {
        let Self::Ready(node) = self else {
            return;
        };
        let (state, reason) = guard_line(status);
        if let Err(reason) = node.guard(state, reason) {
            self.fail(reason);
        }
    }

    /// Stop measuring: the log and the PCR may disagree from here on.
    fn fail(&mut self, reason: String) {
        eprintln!(
            "{} TPM attestation stopped for this warden: {reason}",
            tag()
        );
        *self = Self::Unavailable(reason);
    }
}

type Device = Box<dyn Transport + Send>;

static ATTESTATION: Mutex<Attestation<Device>> = Mutex::new(Attestation::Disabled);
static TAG: OnceLock<&'static str> = OnceLock::new();

fn tag() -> &'static str {
    TAG.get().copied().unwrap_or("[warden]")
}

fn attestation() -> MutexGuard<'static, Attestation<Device>> {
    ATTESTATION.lock().unwrap_or_else(|poisoned| {
        // A panic while a line was being written or extended may have left
        // the log and the PCR disagreeing: the node is dropped rather than
        // trusted.
        let mut st = poisoned.into_inner();
        *st = Attestation::Unavailable(
            "a TPM operation stopped half way; the log and the PCR may disagree in this boot"
                .to_owned(),
        );
        ATTESTATION.clear_poison();
        st
    })
}

/// Turn TPM attestation on as `fence` says, before the warden confines
/// itself: open the device, create the attestation key, open the log in
/// `log_dir` and write its first lines. Without a fence it stays off.
pub fn install(fence: Option<&TpmFence>, log_dir: &Path, tag: &'static str) {
    let _ = TAG.set(tag);
    let next = match fence {
        None => Attestation::Disabled,
        Some(fence) => match open(fence, log_dir) {
            Ok(node) => {
                eprintln!(
                    "{tag} TPM attestation on: PCR {}, measurement log {}",
                    fence.pcr,
                    node.log.path().display()
                );
                Attestation::Ready(Box::new(node))
            }
            Err(reason) => {
                eprintln!("{tag} TPM attestation unavailable: {reason}");
                Attestation::Unavailable(reason)
            }
        },
    };
    let mut st = attestation();
    *st = next;
    st.note_guard(&load_guard::installed());
}

fn open(fence: &TpmFence, log_dir: &Path) -> Result<Node<Device>, String> {
    resource_manager(&fence.device)?;
    let device = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&fence.device)
        .map_err(|e| format!("open {}: {e}", fence.device))?;
    let transport: Device = Box::new(Stream::new(device));
    Node::open(transport, fence.pcr, log_dir, Sources::host())
}

/// Refuse any device but a kernel resource manager (`/dev/tpmrmN`).
///
/// # Errors
///
/// `device` is the raw TPM or anything else.
pub fn resource_manager(device: &str) -> Result<(), String> {
    let path = Path::new(device);
    let is_rm = path.parent() == Some(Path::new("/dev"))
        && path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_prefix("tpmrm"))
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    if is_rm {
        Ok(())
    } else {
        Err(format!(
            "{device}: the warden speaks only through the kernel resource manager \
             (/dev/tpmrmN), never the raw TPM"
        ))
    }
}

/// Answer a `Tpm` command. A quote releases the TPM lock before it reads
/// the firmware log and the IMA list.
#[must_use]
pub fn handle(cmd: &Command) -> Response {
    let answer = attestation().answer(cmd);
    match answer {
        Answer::Done(response) => response,
        Answer::Quote(parts) => parts.finish(guard_reported(&load_guard::installed())),
    }
}

/// Write a `guard` line for the guard as it is now, when it changed.
pub fn record_guard(status: &load_guard::Status) {
    attestation().note_guard(status);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// A transport no test reaches: the TPM is off or unavailable.
    type Unreached = Stream<Cursor<Vec<u8>>>;

    fn every_tpm_command() -> Vec<Command> {
        vec![
            Command::TpmStatus,
            Command::TpmMeasure {
                event: TpmEvent::Load {
                    object: "xdp-firewall".into(),
                    object_sha256: [0x9f; 32],
                    program: "xdp_firewall".into(),
                    signed: true,
                },
            },
            Command::TpmQuote {
                nonce: vec![7; TPM_NONCE_LEN],
                ima_from: 0,
            },
            Command::TpmEnrolment,
            Command::TpmActivateCredential {
                credential_blob: vec![1; 68],
                encrypted_secret: vec![2; 256],
            },
        ]
    }

    fn done(answer: Answer) -> Response {
        match answer {
            Answer::Done(response) => response,
            Answer::Quote(_) => panic!("a quote from a TPM that is not ready"),
        }
    }

    #[test]
    fn a_warden_without_a_tpm_answers_every_tpm_command_with_its_status() {
        let mut off = Attestation::<Unreached>::Disabled;
        let mut broken =
            Attestation::<Unreached>::Unavailable("open /dev/tpmrm0: no such device".into());
        for cmd in every_tpm_command() {
            assert_eq!(
                done(off.answer(&cmd)),
                Response::TpmStatus {
                    status: TpmStatus::Disabled
                },
                "{cmd:?}"
            );
            assert_eq!(
                done(broken.answer(&cmd)),
                Response::TpmStatus {
                    status: TpmStatus::Unavailable {
                        reason: "open /dev/tpmrm0: no such device".into()
                    }
                },
                "{cmd:?}"
            );
        }
        // Writing a guard line without a TPM does nothing.
        off.note_guard(&load_guard::Status::Attached);
        assert_eq!(off.status(), TpmStatus::Disabled);
    }

    #[test]
    fn only_the_resource_manager_is_opened() {
        assert_eq!(resource_manager("/dev/tpmrm0"), Ok(()));
        assert_eq!(resource_manager("/dev/tpmrm12"), Ok(()));
        for refused in [
            "/dev/tpm0",
            "/dev/tpmrm",
            "/dev/tpmrm0x",
            "/tmp/tpmrm0",
            "/dev/../dev/tpm0",
            "",
        ] {
            assert!(resource_manager(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn the_guard_is_reported_attached_only_when_it_is() {
        assert_eq!(
            guard_line(&load_guard::Status::Attached),
            (GuardState::Enforced, None)
        );
        assert_eq!(
            guard_reported(&load_guard::Status::Attached),
            LoadGuard::Attached
        );
        // Ready is prepared, not attached: the agent's start-up probes run
        // without it.
        assert!(matches!(
            guard_reported(&load_guard::Status::Ready),
            LoadGuard::Absent { .. }
        ));
        assert_eq!(
            guard_line(&load_guard::Status::Absent("no BPF LSM".into())),
            (GuardState::Absent, Some("no BPF LSM".into()))
        );
    }

    #[test]
    fn the_log_starts_per_boot_resumes_in_the_same_boot_and_keeps_its_modes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let logs = dir.path().join("tpm");
        let (mut log, continuation) = MeasurementLog::open(&logs, "boot-a").expect("open");
        assert_eq!(continuation, Continuation::Start);
        let (seq, line) = log
            .encode(Entry::Start {
                boot_id: "boot-a".into(),
                tpm_reset_count: 0,
                pcr: 13,
                warden_version: "0.0.0-dev".into(),
            })
            .expect("encode");
        log.write(seq, &line).expect("write");
        let (seq, line) = log
            .encode(Entry::Guard {
                state: GuardState::Absent,
                reason: Some("no BPF LSM".into()),
            })
            .expect("encode");
        assert_eq!(seq, 1);
        log.write(seq, &line).expect("write");
        drop(log);

        let mode = |p: &Path| fs::metadata(p).expect("stat").permissions().mode() & 0o777;
        assert_eq!(mode(&logs), 0o700);
        assert_eq!(mode(&logs.join(mlog::FILE_NAME)), 0o600);

        let (log, continuation) = MeasurementLog::open(&logs, "boot-a").expect("reopen");
        assert_eq!(
            continuation,
            Continuation::Resume {
                next_seq: 2,
                full: false
            }
        );
        let read = mlog::parse(&fs::read(log.path()).expect("read")).expect("parse");
        assert_eq!(read.len(), 2);
        // The digest extended is the one a verifier recomputes from the file.
        assert_eq!(read[1].digest, mlog::line_digest(&line));
        drop(log);

        let (log, continuation) = MeasurementLog::open(&logs, "boot-b").expect("new boot");
        assert_eq!(continuation, Continuation::Start);
        assert_eq!(fs::read(log.path()).expect("read"), b"");
    }

    #[test]
    fn a_log_that_does_not_open_with_a_start_line_is_left_as_it_is() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(mlog::FILE_NAME);
        let foreign = b"{\"v\":1,\"seq\":0,\"time\":\"2026-12-05T09:18:43Z\",\"kind\":\"full\",\"cap_bytes\":1}\n";
        fs::write(&path, foreign).expect("write");
        assert!(MeasurementLog::open(dir.path(), "boot-a").is_err());
        assert_eq!(fs::read(&path).expect("read"), foreign);
    }

    /// An `ima-ng` entry with a SHA-256 file digest, as the kernel writes it.
    fn ima_ng(path: &str) -> Vec<u8> {
        ima_ng_of(path, &[0x11; 32])
    }

    /// An `ima-ng` entry for a file whose SHA-256 is `file_sha256`.
    fn ima_ng_of(path: &str, file_sha256: &[u8; 32]) -> Vec<u8> {
        let mut data = Vec::new();
        let digest = [b"sha256:\0".as_slice(), file_sha256].concat();
        data.extend_from_slice(&u32::try_from(digest.len()).unwrap().to_le_bytes());
        data.extend_from_slice(&digest);
        let name = [path.as_bytes(), b"\0"].concat();
        data.extend_from_slice(&u32::try_from(name.len()).unwrap().to_le_bytes());
        data.extend_from_slice(&name);
        let mut entry = Vec::new();
        entry.extend_from_slice(&10u32.to_le_bytes());
        entry.extend_from_slice(&ebpfsentinel_tpm::sha256(&data)[..20]);
        entry.extend_from_slice(&6u32.to_le_bytes());
        entry.extend_from_slice(b"ima-ng");
        entry.extend_from_slice(&u32::try_from(data.len()).unwrap().to_le_bytes());
        entry.extend_from_slice(&data);
        entry
    }

    #[test]
    fn the_ima_list_is_paged_at_entry_boundaries() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("binary_runtime_measurements");
        let first = ima_ng("/usr/bin/warden");
        let second = ima_ng("/usr/bin/ebpfsentinel-agent");
        fs::write(&path, [first.clone(), second.clone()].concat()).expect("write");

        let all = ima_page(&path, 0, 1 << 20).expect("page");
        assert_eq!(all.next, (first.len() + second.len()) as u64);
        assert!(!all.truncated);

        // A page too small for both ends after the first, and says more is
        // left.
        let cut = ima_page(&path, 0, first.len() + 10).expect("page");
        assert_eq!(cut.bytes, first);
        assert!(cut.truncated);
        let rest = ima_page(&path, cut.next, 1 << 20).expect("page");
        assert_eq!(rest.bytes, second);
        assert!(!rest.truncated);

        // An entry larger than a page, or a page asked for from inside an
        // entry, is an error, not an empty page that never advances.
        assert!(ima_page(&path, 0, 10).is_err());
        assert!(ima_page(&path, 3, 1 << 20).is_err());

        let none = ima_page(&dir.path().join("absent"), 0, 1 << 20).expect("no IMA");
        assert!(none.bytes.is_empty() && !none.truncated && none.next == 0);
    }

    #[test]
    fn the_warden_finds_its_executable_in_the_ima_list_by_digest_alone() {
        let dir = tempfile::tempdir().expect("tempdir");
        let executable = dir.path().join("ebpfsentinel-warden");
        fs::write(&executable, b"the warden's bytes").expect("write");
        let digest = ebpfsentinel_tpm::sha256(b"the warden's bytes");
        let list = dir.path().join("binary_runtime_measurements");
        let sources = |ima_log: PathBuf| Sources {
            boot_id: dir.path().join("boot_id"),
            uefi_log: dir.path().join("absent-uefi"),
            systemd_log: dir.path().join("absent-systemd"),
            ima_log,
            executable: executable.clone(),
        };

        // Measured under another path: the digest is what counts.
        fs::write(
            &list,
            [ima_ng("/usr/bin/other"), ima_ng_of("/opt/warden", &digest)].concat(),
        )
        .expect("write");
        assert_eq!(ima_holds(&list, &digest), Ok(true));
        assert!(executable_measured(&sources(list.clone())));

        // Another file at the warden's path is not the warden.
        fs::write(&list, ima_ng("/usr/bin/ebpfsentinel-warden")).expect("write");
        assert_eq!(ima_holds(&list, &digest), Ok(false));
        assert!(!executable_measured(&sources(list)));

        // A host without IMA has no list, and no evidence.
        assert!(!executable_measured(&sources(dir.path().join("absent"))));
    }

    #[test]
    fn a_side_log_the_host_does_not_have_is_none() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert_eq!(read_optional(&dir.path().join("tpm2-measure.log")), None);
        let present = dir.path().join("binary_bios_measurements");
        fs::write(&present, [1, 2, 3]).expect("write");
        assert_eq!(read_optional(&present), Some(vec![1, 2, 3]));
    }

    /// Against a swtpm socket named by `TPM_TEST_SWTPM_SOCKET`; without it
    /// the test says so and does nothing. One test, so one connection.
    #[test]
    fn a_swtpm_node_measures_quotes_and_enrols() {
        use ebpfsentinel_tpm::replay;
        use std::os::unix::net::UnixStream;

        let Ok(socket) = std::env::var("TPM_TEST_SWTPM_SOCKET") else {
            eprintln!("TPM_TEST_SWTPM_SOCKET unset: the swtpm suite did nothing");
            return;
        };
        let dir = tempfile::tempdir().expect("tempdir");
        let boot_id = dir.path().join("boot_id");
        fs::write(&boot_id, "0b5c6d1e-8f2a-4c3b-9d4e-5f6a7b8c9d0e\n").expect("boot id");
        let sources = Sources {
            boot_id,
            uefi_log: dir.path().join("absent-uefi"),
            systemd_log: dir.path().join("absent-systemd"),
            ima_log: dir.path().join("absent-ima"),
            executable: dir.path().join("absent-executable"),
        };
        let transport = Stream::new(UnixStream::connect(socket).expect("connect swtpm"));
        let node = Node::open(transport, 13, &dir.path().join("tpm"), sources).expect("open");
        let mut att = Attestation::Ready(Box::new(node));
        att.note_guard(&load_guard::Status::Attached);

        let before = match &mut att {
            Attestation::Ready(node) => node.tpm.pcr_read(&[13]).expect("read")[0].1,
            _ => panic!("not ready"),
        };
        let seq = match done(att.answer(&every_tpm_command()[1])) {
            Response::TpmMeasured { seq } => seq,
            other => panic!("{other:?}"),
        };
        assert_eq!(seq, 2, "start, guard, then the load");
        let outcome = Command::TpmMeasure {
            event: TpmEvent::Outcome {
                of_seq: seq,
                outcome: LoadOutcome::Loaded,
                errno: None,
            },
        };
        assert_eq!(done(att.answer(&outcome)), Response::TpmMeasured { seq: 3 });
        let ahead = Command::TpmMeasure {
            event: TpmEvent::Outcome {
                of_seq: 99,
                outcome: LoadOutcome::Failed,
                errno: Some(-1),
            },
        };
        assert!(matches!(done(att.answer(&ahead)), Response::Error { .. }));

        let reply = match att.answer(&every_tpm_command()[2]) {
            Answer::Quote(parts) => match parts.finish(LoadGuard::Attached) {
                Response::TpmQuote(reply) => reply,
                other => panic!("{other:?}"),
            },
            Answer::Done(other) => panic!("{other:?}"),
        };
        let attest = TpmsAttest::parse(&reply.attest).expect("attest");
        assert_eq!(attest.extra_data, vec![7; TPM_NONCE_LEN]);
        assert_eq!(attest.pcr_select[0].pcrs, ebpfsentinel_tpm::quoted_pcrs(13));
        assert_eq!(
            attest.pcr_digest,
            replay::pcr_digest(&attest.pcr_select, &reply.pcr_values).expect("digest")
        );
        // The two lines measured after `before` take PCR 13 to the quoted
        // value.
        let lines = mlog::parse(&reply.measurement_log).expect("log");
        let digests: Vec<[u8; 32]> = lines[2..].iter().map(|l| l.digest).collect();
        let quoted = reply
            .pcr_values
            .iter()
            .find(|(pcr, _)| *pcr == 13)
            .expect("PCR 13")
            .1;
        assert_eq!(replay::replay_from(before, digests), quoted);
        assert!(reply.uefi_log.is_none() && reply.systemd_log.is_none());
        assert!(reply.ima_log.bytes.is_empty());

        match done(att.answer(&Command::TpmEnrolment)) {
            Response::TpmEnrolment(enrolment) => {
                assert_eq!(enrolment.ak_public, reply.ak_public);
                let ak = public::TpmtPublic::parse(&enrolment.ak_public).expect("ak");
                assert_eq!(ak.name().expect("name"), enrolment.ak_name);
                assert_eq!(enrolment.ek_template, EkTemplate::RsaL1);
            }
            other => panic!("{other:?}"),
        }
        // A credential made for nothing this TPM holds is refused, and the
        // node goes on.
        assert!(matches!(
            done(att.answer(&every_tpm_command()[4])),
            Response::Error { .. }
        ));
        assert!(matches!(
            att.status(),
            TpmStatus::Ready {
                pcr: 13,
                executable_in_ima: false,
                ..
            }
        ));

        // A raw swtpm socket has no resource manager to flush on close, as
        // `/dev/tpmrm0` does: give the slots back for the next run.
        if let Attestation::Ready(node) = &mut att {
            node.tpm.flush_context(node.ak.handle).expect("flush ak");
            if let Some(ek) = &node.ek
                && ek.object.handle >> 24 == 0x80
            {
                node.tpm.flush_context(ek.object.handle).expect("flush ek");
            }
        }
    }
}
