//! Pure-userspace client for the eBPFsentinel **warden**.
//!
//! The rootless agent links this crate (and only this crate, plus
//! `ebpfsentinel-warden-proto`) to reach the privileged warden: it owns no `bpf()`
//! / netlink fd and carries no `unsafe` or `libc`, so an agent that routes its
//! kernel operations through [`WardenClient`] can run under `RuntimeDefault`
//! seccomp with every capability dropped.
//!
//! A client connects over the warden's `AF_UNIX` socket, completes the versioned
//! [`Hello`](ebpfsentinel_warden_proto::Command::Hello) handshake once, then issues
//! one [`Command`] per call and reads back its [`Response`]. The control path
//! (conntrack reads/teardown, route programming, gratuitous ARP) is rare, so a
//! simple synchronous request/response loop over the raw stream is sufficient -
//! the hot event path never crosses this client.
//!
//! The optional `fd-pass` feature adds [`WardenClient::pcap_open`], which receives
//! an `AF_PACKET` capture-socket fd over `SCM_RIGHTS`. That receive is the only
//! `libc`/`unsafe` in this crate; with the feature off the crate is
//! `#![forbid(unsafe_code)]`.

#![cfg_attr(not(feature = "fd-pass"), forbid(unsafe_code))]

use std::io;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use ebpfsentinel_warden_proto::{
    Command, LoadGuard, PROTOCOL_VERSION, Response, read_frame, write_frame,
};
// Re-exported under their real names so callers of the typed control methods can
// build request values without taking a direct dependency on the protocol crate.
pub use ebpfsentinel_warden_proto::{
    BindProbe, ConntrackRestore, ConntrackSysctl, ConntrackTuple, DlpTarget, ExecutableIdentity,
    FileRoot, FimCanary, FimEvent, FimFacts, FimFile, FimFileType, FimMark, FimReading, FimXattr,
    GoExecutable, GoExecutableScan, HeldBpfObjects, HiddenProcessReading, ListedPort, MappedFile,
    MappingScan, NamespaceIdReading, NamespacePortReading, NetworkProgram, OPENER_READINGS_MAX,
    OpenIntent, OpenerReading, PacketSocket, PidObservation, PodmanRecord, PodmanStoreRead,
    PolicyRouting, PolicyRuleSpec, ProcessFactsReading, ProcessMappings, ProcessStamp,
    ROOTED_CHUNK_MAX, RootRuntime, RootedFile, RootedRead, RouteSpec, TaskIdentity,
    hidden_processes_call_timeout,
};
pub use ebpfsentinel_warden_proto::{
    EkTemplate, ImaPage, LoadOutcome, TPM_NONCE_LEN, TpmEnrolmentReply, TpmEvent, TpmQuoteReply,
    TpmStatus,
};

/// The warden answered a TPM command with its status instead: attestation
/// is off, the TPM is unavailable, or the measurement log is full. Carried
/// inside an [`io::Error`] of kind [`io::ErrorKind::Unsupported`]; the
/// caller reads it back with `get_ref` and `downcast_ref`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TpmNotReady(pub TpmStatus);

impl std::fmt::Display for TpmNotReady {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0, f)
    }
}

impl std::error::Error for TpmNotReady {}

/// `resp` to the TPM command `op`: the status in place of an answer is
/// [`TpmNotReady`], anything else unexpected.
fn tpm_unexpected(op: &str, resp: &Response) -> io::Error {
    match resp {
        Response::TpmStatus { status } => {
            io::Error::new(io::ErrorKind::Unsupported, TpmNotReady(status.clone()))
        }
        other => unexpected(op, other),
    }
}

/// How long one warden call may take before the client gives up on it.
///
/// Every operation here is a control-plane rarity - a conntrack read, a route
/// write, a capture socket - and all of them are cheap in the warden, so five
/// seconds is already far past "slow". Without a bound the client blocks in
/// `read` for as long as the warden stays alive and silent, which is what a
/// warden wedged in a child process looks like, and a caller that never
/// returns is worse than one that fails: a stop cannot complete, and in an
/// async caller the worker thread goes with it.
pub const CALL_TIMEOUT: Duration = Duration::from_secs(5);

/// Whether an error is the socket timeout firing rather than a real failure.
///
/// A read that times out surfaces as `WouldBlock` on some platforms and
/// `TimedOut` on others, and `SO_RCVTIMEO` reports either depending on whether
/// any byte arrived first, so both count.
fn is_timeout(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

/// A connected, handshaked client to a warden socket.
pub struct WardenClient {
    stream: UnixStream,
    timeout: Duration,
    /// Set when a call timed out. The frame that timed out may be half-read and
    /// the answer may still arrive, so the connection is never used again.
    timed_out: bool,
}

impl WardenClient {
    /// Connect to the warden listening at `path` and complete the `Hello`
    /// handshake. Fails if the socket is absent, the peer is not a warden, or the
    /// warden runs an incompatible [`PROTOCOL_VERSION`].
    pub fn connect<P: AsRef<Path>>(path: P) -> io::Result<Self> {
        Self::connect_with_timeout(path, CALL_TIMEOUT)
    }

    /// Connect with an explicit per-call timeout instead of [`CALL_TIMEOUT`].
    /// `timeout` must be non-zero, which the socket options require.
    pub fn connect_with_timeout<P: AsRef<Path>>(path: P, timeout: Duration) -> io::Result<Self> {
        let stream = UnixStream::connect(path)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        let mut client = Self {
            stream,
            timeout,
            timed_out: false,
        };
        client.handshake()?;
        Ok(client)
    }

    /// Whether a call on this connection has timed out, which makes the
    /// connection unusable: the caller is expected to drop it and reconnect.
    #[must_use]
    pub fn timed_out(&self) -> bool {
        self.timed_out
    }

    /// Turn a timeout into an error naming the call, and remember that this
    /// connection can no longer be trusted to be in sync.
    fn classify<T>(&mut self, op: &str, phase: &str, result: io::Result<T>) -> io::Result<T> {
        match result {
            Err(e) if is_timeout(&e) => {
                self.timed_out = true;
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "{op}: timed out {phase} the warden after {:?}",
                        self.timeout
                    ),
                ))
            }
            other => other,
        }
    }

    /// Refuse to write onto a connection whose last call timed out.
    fn check_usable(&self, op: &str) -> io::Result<()> {
        if self.timed_out {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("{op}: this warden connection was abandoned after an earlier timeout"),
            ));
        }
        Ok(())
    }

    /// Write one command frame, bounded by the send timeout.
    fn send(&mut self, cmd: &Command) -> io::Result<()> {
        let op = cmd.name();
        self.check_usable(op)?;
        let result = write_frame(&mut self.stream, cmd);
        self.classify(op, "sending to", result)
    }

    /// Read one response frame, bounded by the receive timeout.
    fn recv(&mut self, op: &str) -> io::Result<Response> {
        self.check_usable(op)?;
        let result = read_frame::<_, Response>(&mut self.stream);
        self.classify(op, "waiting for an answer from", result)
    }

    /// Send `Hello` and require a matching-version `HelloOk`.
    fn handshake(&mut self) -> io::Result<()> {
        self.send(&Command::Hello {
            version: PROTOCOL_VERSION,
        })?;
        match self.recv("Hello")? {
            Response::HelloOk { version } if version == PROTOCOL_VERSION => Ok(()),
            Response::HelloOk { version } => Err(io::Error::other(format!(
                "warden protocol version {version} != client {PROTOCOL_VERSION}"
            ))),
            Response::Error { message } => Err(io::Error::other(message)),
            other => Err(io::Error::other(format!(
                "unexpected handshake response: {other:?}"
            ))),
        }
    }

    /// Issue one command and read its response.
    fn call(&mut self, cmd: &Command) -> io::Result<Response> {
        self.send(cmd)?;
        self.recv(cmd.name())
    }

    /// Ask the warden to scan `/proc` for SSL libraries and return the DLP
    /// targets (deduped by inode, with offsets resolved). The rootless agent
    /// cannot read other processes' `/proc`, so this discovery is brokered.
    pub fn dlp_scan(&mut self) -> io::Result<Vec<DlpTarget>> {
        match self.call(&Command::DlpScan)? {
            Response::DlpTargets { targets } => Ok(targets),
            other => Err(unexpected("DlpScan", &other)),
        }
    }

    /// Issue an opaque, namespaced extension command and return the reply payload.
    /// The OSS warden installs no handler, so it answers `Unimplemented` (surfaced
    /// here as an error); a downstream warden (e.g. the enterprise warden) with a
    /// handler for `kind` returns the bytes it produced. Lets a downstream client
    /// add privileged operations without changing the shared protocol.
    pub fn extension(&mut self, kind: &str, payload: Vec<u8>) -> io::Result<Vec<u8>> {
        match self.call(&Command::Extension {
            kind: kind.to_string(),
            payload,
        })? {
            Response::Extension { payload } => Ok(payload),
            other => Err(unexpected("Extension", &other)),
        }
    }

    /// Read the program ids on `iface`'s TCX ingress or egress hook, in run
    /// order. The agent's own user namespace cannot issue `BPF_PROG_QUERY`.
    pub fn tcx_chain(&mut self, iface: &str, egress: bool) -> io::Result<Vec<u32>> {
        match self.call(&Command::TcxChain {
            iface: iface.to_owned(),
            egress,
        })? {
            Response::TcxChain { prog_ids } => Ok(prog_ids),
            other => Err(unexpected("TcxChain", &other)),
        }
    }

    /// Name the executable process `pid` runs. `None` when the process is
    /// gone or its link is unreadable; the agent's own user namespace cannot
    /// pass the ptrace check `/proc/<pid>/exe` asks for.
    pub fn read_executable(&mut self, pid: u32) -> io::Result<Option<ExecutableIdentity>> {
        match self.call(&Command::ReadExecutable { pid })? {
            Response::Executable { executable } => Ok(executable),
            other => Err(unexpected("ReadExecutable", &other)),
        }
    }

    /// Read the two facts the process detection weighs about `pid`. `None`
    /// when the process is gone or its `exe` link is unreadable.
    pub fn read_process_facts(&mut self, pid: u32) -> io::Result<Option<ProcessFactsReading>> {
        match self.call(&Command::ReadProcessFacts { pid })? {
            Response::ProcessFacts { facts } => Ok(facts),
            other => Err(unexpected("ReadProcessFacts", &other)),
        }
    }

    /// Read the one client file service process `pid` serves. `None` when
    /// the process is gone, holds no file-service connection, or serves
    /// several addresses.
    pub fn read_served_peer(&mut self, pid: u32) -> io::Result<Option<std::net::IpAddr>> {
        match self.call(&Command::ReadServedPeer { pid })? {
            Response::ServedPeer { peer } => Ok(peer),
            other => Err(unexpected("ReadServedPeer", &other)),
        }
    }

    /// List the processes connected to a file-service port of one of
    /// `servers`, lowest pid first.
    pub fn read_share_writers(&mut self, servers: &[std::net::IpAddr]) -> io::Result<Vec<u32>> {
        match self.call(&Command::ReadShareWriters {
            servers: servers.to_vec(),
        })? {
            Response::ShareWriters { pids } => Ok(pids),
            other => Err(unexpected("ReadShareWriters", &other)),
        }
    }

    /// Ask the warden to open the file `pid` runs, read-only, and receive the
    /// descriptor over `SCM_RIGHTS`. A process that is gone answers a typed
    /// error rather than a descriptor.
    #[cfg(feature = "fd-pass")]
    pub fn open_executable(&mut self, pid: u32) -> io::Result<std::os::fd::OwnedFd> {
        self.send(&Command::OpenExecutable { pid })?;
        match self.recv("OpenExecutable")? {
            Response::FdReady => {
                let result = fd_pass::recv_one_fd(&self.stream);
                self.classify("OpenExecutable", "waiting for the executable from", result)
            }
            other => Err(unexpected("OpenExecutable", &other)),
        }
    }

    /// Ask the warden to connect to user `uid`'s rootless Podman API and
    /// receive the connected stream over `SCM_RIGHTS`. A user with no socket,
    /// or a socket somebody else owns, answers a typed error.
    #[cfg(feature = "fd-pass")]
    pub fn connect_podman(&mut self, uid: u32) -> io::Result<std::os::fd::OwnedFd> {
        self.send(&Command::ConnectPodman { uid })?;
        match self.recv("ConnectPodman")? {
            Response::FdReady => {
                let result = fd_pass::recv_one_fd(&self.stream);
                self.classify(
                    "ConnectPodman",
                    "waiting for the Podman connection from",
                    result,
                )
            }
            other => Err(unexpected("ConnectPodman", &other)),
        }
    }

    /// Ask the warden for a relay to `runtime`, a runtime root runs, and
    /// receive the agent's end over `SCM_RIGHTS`: a stream on which one read
    /// the warden forwards is answered. A runtime with no socket, or a socket
    /// root does not own, answers a typed error.
    #[cfg(feature = "fd-pass")]
    pub fn connect_root_runtime(
        &mut self,
        runtime: RootRuntime,
    ) -> io::Result<std::os::fd::OwnedFd> {
        self.send(&Command::ConnectRootRuntime { runtime })?;
        match self.recv("ConnectRootRuntime")? {
            Response::FdReady => {
                let result = fd_pass::recv_one_fd(&self.stream);
                self.classify(
                    "ConnectRootRuntime",
                    "waiting for the runtime relay from",
                    result,
                )
            }
            other => Err(unexpected("ConnectRootRuntime", &other)),
        }
    }

    /// Ask the warden to bind the DNS allow-list resolver's socket on
    /// `listen`, UDP or a TCP listener when `stream`, and receive it over
    /// `SCM_RIGHTS`.
    #[cfg(feature = "fd-pass")]
    pub fn resolver_socket(
        &mut self,
        listen: std::net::SocketAddr,
        stream: bool,
    ) -> io::Result<std::os::fd::OwnedFd> {
        self.send(&Command::ResolverSocket { listen, stream })?;
        match self.recv("ResolverSocket")? {
            Response::FdReady => {
                let result = fd_pass::recv_one_fd(&self.stream);
                self.classify(
                    "ResolverSocket",
                    "waiting for the resolver socket from",
                    result,
                )
            }
            other => Err(unexpected("ResolverSocket", &other)),
        }
    }

    /// Pin the link `link_fd` (handed over `SCM_RIGHTS`) under `name` in the
    /// warden's link directory on the host bpffs, where it outlives the
    /// agent's own mount namespace.
    #[cfg(feature = "fd-pass")]
    pub fn pin_link(&mut self, name: &str, link_fd: std::os::fd::RawFd) -> io::Result<()> {
        use std::os::fd::AsRawFd;
        self.send(&Command::PinLink {
            name: name.to_owned(),
        })?;
        let sent = fd_pass::send_one_fd(self.stream.as_raw_fd(), link_fd);
        self.classify("PinLink", "sending the link fd to", sent)?;
        match self.recv("PinLink")? {
            Response::Ok => Ok(()),
            Response::Error { message } => Err(io::Error::other(message)),
            other => Err(unexpected("PinLink", &other)),
        }
    }

    /// Name every link pinned in the warden's link directory.
    pub fn pinned_links(&mut self) -> io::Result<Vec<String>> {
        match self.call(&Command::PinnedLinks)? {
            Response::PinnedLinks { names } => Ok(names),
            other => Err(unexpected("PinnedLinks", &other)),
        }
    }

    /// Open the pinned link `name` and receive its fd over `SCM_RIGHTS`.
    #[cfg(feature = "fd-pass")]
    pub fn open_pinned_link(&mut self, name: &str) -> io::Result<std::os::fd::OwnedFd> {
        self.send(&Command::OpenPinnedLink {
            name: name.to_owned(),
        })?;
        match self.recv("OpenPinnedLink")? {
            Response::FdReady => {
                let result = fd_pass::recv_one_fd(&self.stream);
                self.classify("OpenPinnedLink", "waiting for the link fd from", result)
            }
            other => Err(unexpected("OpenPinnedLink", &other)),
        }
    }

    /// Remove the pins `names`, or every pin when `names` is empty.
    pub fn unpin_links(&mut self, names: &[String]) -> io::Result<()> {
        self.expect_ok(
            &Command::UnpinLinks {
                names: names.to_vec(),
            },
            "UnpinLinks",
        )
    }

    /// List every packet socket on the node, with its holder and its filter.
    pub fn packet_sockets(&mut self) -> io::Result<Vec<PacketSocket>> {
        match self.call(&Command::PacketSockets)? {
            Response::PacketSockets { sockets } => Ok(sockets),
            other => Err(unexpected("PacketSockets", &other)),
        }
    }

    /// List every eBPF program on the node's network path, with where it is
    /// attached and who holds it.
    pub fn network_programs(&mut self) -> io::Result<Vec<NetworkProgram>> {
        match self.call(&Command::NetworkPrograms)? {
            Response::NetworkPrograms { programs } => Ok(programs),
            other => Err(unexpected("NetworkPrograms", &other)),
        }
    }

    /// Read every network namespace's listings and probe `ports` against
    /// them, twice over.
    pub fn hidden_ports(&mut self, ports: &[u16]) -> io::Result<Vec<NamespacePortReading>> {
        match self.call(&Command::HiddenPorts {
            ports: ports.to_vec(),
        })? {
            Response::HiddenPorts { namespaces } => Ok(namespaces),
            other => Err(unexpected("HiddenPorts", &other)),
        }
    }

    /// Name every network namespace's id and a process inside it.
    pub fn namespace_ids(&mut self) -> io::Result<Vec<NamespaceIdReading>> {
        match self.call(&Command::NamespaceIds)? {
            Response::NamespaceIds { namespaces } => Ok(namespaces),
            other => Err(unexpected("NamespaceIds", &other)),
        }
    }

    /// List `/proc` and signal the pid space at about `rate` pids a second,
    /// twice over for what answered and was not listed.
    pub fn hidden_processes(&mut self, rate: u32) -> io::Result<HiddenProcessReading> {
        match self.call(&Command::HiddenProcesses { rate })? {
            Response::HiddenProcesses { reading } => Ok(reading),
            other => Err(unexpected("HiddenProcesses", &other)),
        }
    }

    /// List the distinct filesystem roots processes run in.
    pub fn file_roots(&mut self) -> io::Result<Vec<FileRoot>> {
        match self.call(&Command::FileRoots)? {
            Response::FileRoots { roots } => Ok(roots),
            other => Err(unexpected("FileRoots", &other)),
        }
    }

    /// Read a piece of `file` inside the root of `pid`.
    pub fn read_rooted_file(
        &mut self,
        pid: u32,
        file: RootedFile,
        offset: u64,
        len: u32,
    ) -> io::Result<RootedRead> {
        match self.call(&Command::ReadRootedFile {
            pid,
            file,
            offset,
            len,
        })? {
            Response::RootedRead { read } => Ok(read),
            other => Err(unexpected("ReadRootedFile", &other)),
        }
    }

    /// Read one Podman container's record from its owner's container store.
    pub fn read_podman_record(
        &mut self,
        uid: Option<u32>,
        store: &str,
        id: &str,
    ) -> io::Result<PodmanStoreRead> {
        match self.call(&Command::ReadPodmanRecord {
            uid,
            store: store.to_owned(),
            id: id.to_owned(),
        })? {
            Response::PodmanRecord { read } => Ok(read),
            other => Err(unexpected("ReadPodmanRecord", &other)),
        }
    }

    /// Hand back the build information section of every running Go
    /// executable.
    pub fn go_executables(&mut self) -> io::Result<GoExecutableScan> {
        match self.call(&Command::GoExecutables)? {
            Response::GoExecutables { scan } => Ok(scan),
            other => Err(unexpected("GoExecutables", &other)),
        }
    }

    /// List every process and read the executable mappings of those whose
    /// stamp is not in `known`.
    pub fn process_mappings(&mut self, known: &[ProcessStamp]) -> io::Result<MappingScan> {
        match self.call(&Command::ProcessMappings {
            known: known.to_vec(),
        })? {
            Response::ProcessMappings { scan } => Ok(scan),
            other => Err(unexpected("ProcessMappings", &other)),
        }
    }

    /// Read what each thread blocked on a permission event says about its
    /// open, one reading per thread in the order asked.
    pub fn opener_readings(&mut self, tids: &[u32]) -> io::Result<Vec<OpenerReading>> {
        match self.call(&Command::OpenerReadings {
            tids: tids.to_vec(),
        })? {
            Response::OpenerReadings { readings } => Ok(readings),
            other => Err(unexpected("OpenerReadings", &other)),
        }
    }

    /// Name the warden's own thread group and pid namespace.
    pub fn identity(&mut self) -> io::Result<TaskIdentity> {
        match self.call(&Command::Identity)? {
            Response::Identity { identity } => Ok(identity),
            other => Err(unexpected("Identity", &other)),
        }
    }

    /// Whether the warden measures loads into its TPM, and why not.
    pub fn tpm_status(&mut self) -> io::Result<TpmStatus> {
        match self.call(&Command::TpmStatus)? {
            Response::TpmStatus { status } => Ok(status),
            other => Err(unexpected("TpmStatus", &other)),
        }
    }

    /// Have the warden write `event` to its measurement log and extend it
    /// into its PCR. Returns the line's `seq`, which an `outcome` names.
    ///
    /// # Errors
    ///
    /// [`TpmNotReady`] when attestation is off, unavailable or the log is
    /// full; the load goes on either way.
    pub fn tpm_measure(&mut self, event: TpmEvent) -> io::Result<u64> {
        match self.call(&Command::TpmMeasure { event })? {
            Response::TpmMeasured { seq } => Ok(seq),
            other => Err(tpm_unexpected("TpmMeasure", &other)),
        }
    }

    /// A quote over the boot PCRs and the measured one, signed over `nonce`
    /// ([`TPM_NONCE_LEN`] bytes), with the logs they replay from and the IMA
    /// list from byte `ima_from`.
    ///
    /// # Errors
    ///
    /// [`TpmNotReady`], or the TPM refused.
    pub fn tpm_quote(&mut self, nonce: Vec<u8>, ima_from: u64) -> io::Result<TpmQuoteReply> {
        match self.call(&Command::TpmQuote { nonce, ima_from })? {
            Response::TpmQuote(reply) => Ok(*reply),
            other => Err(tpm_unexpected("TpmQuote", &other)),
        }
    }

    /// The attestation key and the endorsement key a verifier enrols this
    /// node with.
    ///
    /// # Errors
    ///
    /// [`TpmNotReady`], or the endorsement key cannot be read or made.
    pub fn tpm_enrolment(&mut self) -> io::Result<TpmEnrolmentReply> {
        match self.call(&Command::TpmEnrolment)? {
            Response::TpmEnrolment(reply) => Ok(*reply),
            other => Err(tpm_unexpected("TpmEnrolment", &other)),
        }
    }

    /// Recover the secret a verifier sealed to this node's endorsement key
    /// and attestation key name: the proof both live in this TPM.
    ///
    /// # Errors
    ///
    /// [`TpmNotReady`], or the TPM refused the credential.
    pub fn tpm_activate_credential(
        &mut self,
        credential_blob: Vec<u8>,
        encrypted_secret: Vec<u8>,
    ) -> io::Result<Vec<u8>> {
        match self.call(&Command::TpmActivateCredential {
            credential_blob,
            encrypted_secret,
        })? {
            Response::TpmActivated { secret } => Ok(secret),
            other => Err(tpm_unexpected("TpmActivateCredential", &other)),
        }
    }

    /// Watch the filesystems holding `paths`, on this connection.
    pub fn fim_open(&mut self, paths: Vec<String>) -> io::Result<Vec<FimMark>> {
        match self.call(&Command::FimOpen { paths })? {
            Response::FimOpened { marks } => Ok(marks),
            other => Err(unexpected("FimOpen", &other)),
        }
    }

    /// Read what the watch on this connection has seen, and whether the
    /// kernel lost changes before it.
    pub fn fim_read(&mut self, max_wait_ms: u32) -> io::Result<(Vec<FimEvent>, bool)> {
        match self.call(&Command::FimRead { max_wait_ms })? {
            Response::FimEvents { events, overflowed } => Ok((events, overflowed)),
            other => Err(unexpected("FimRead", &other)),
        }
    }

    /// Read what each path names on a watched filesystem; fewer answers than
    /// paths means the rest are to be asked for again.
    pub fn fim_facts(
        &mut self,
        paths: Vec<String>,
        max_hash_bytes: u64,
    ) -> io::Result<Vec<FimFacts>> {
        match self.call(&Command::FimFacts {
            paths,
            max_hash_bytes,
        })? {
            Response::FimFactsRead { facts } => Ok(facts),
            other => Err(unexpected("FimFacts", &other)),
        }
    }

    /// Plant a canary at each path and watch it on this connection's watch.
    pub fn fim_canaries(&mut self, paths: Vec<String>) -> io::Result<Vec<FimCanary>> {
        match self.call(&Command::FimCanaries { paths })? {
            Response::FimCanaries { canaries } => Ok(canaries),
            other => Err(unexpected("FimCanaries", &other)),
        }
    }

    /// Read the kernel conntrack table the rootless agent cannot open itself.
    pub fn conntrack_dump(&mut self) -> io::Result<Vec<u8>> {
        match self.call(&Command::ConntrackDump)? {
            Response::Conntrack { table } => Ok(table),
            other => Err(unexpected("ConntrackDump", &other)),
        }
    }

    /// Issue a command that the warden answers with a bare `Ok` on success.
    fn expect_ok(&mut self, cmd: &Command, op: &str) -> io::Result<()> {
        match self.call(cmd)? {
            Response::Ok => Ok(()),
            other => Err(unexpected(op, &other)),
        }
    }

    /// Tear down a single conntrack flow (a `CAP_NET_ADMIN` op).
    pub fn conntrack_delete(&mut self, tuple: ConntrackTuple) -> io::Result<()> {
        self.expect_ok(&Command::ConntrackDelete { tuple }, "ConntrackDelete")
    }

    /// Flush the whole conntrack table.
    pub fn conntrack_flush(&mut self) -> io::Result<()> {
        self.expect_ok(&Command::ConntrackFlush, "ConntrackFlush")
    }

    /// Write one established TCP flow into the conntrack table.
    pub fn conntrack_restore(&mut self, restore: ConntrackRestore) -> io::Result<()> {
        self.expect_ok(&Command::ConntrackRestore { restore }, "ConntrackRestore")
    }

    /// Write the conntrack timeouts, mid-stream pickup and byte accounting
    /// the agent's configuration owns (root's sysctl files).
    pub fn conntrack_settings(&mut self, settings: Vec<(ConntrackSysctl, u64)>) -> io::Result<()> {
        self.expect_ok(
            &Command::ConntrackSettings { settings },
            "ConntrackSettings",
        )
    }

    /// Replace the main table's default route - multi-WAN gateway failover.
    pub fn route_add(&mut self, route: RouteSpec) -> io::Result<()> {
        self.expect_ok(&Command::RouteAdd { route }, "RouteAdd")
    }

    /// Make the kernel hold the routing policies' `plan`, replacing the rules
    /// and gateway routes written before.
    pub fn policy_routing_apply(&mut self, plan: PolicyRouting) -> io::Result<()> {
        self.expect_ok(&Command::PolicyRoutingApply { plan }, "PolicyRoutingApply")
    }

    /// Replace the root qdisc of `iface` with `fq`, for the `QoS` shaper.
    pub fn install_fq(&mut self, iface: &str) -> io::Result<()> {
        self.expect_ok(
            &Command::InstallFq {
                iface: iface.to_owned(),
            },
            "InstallFq",
        )
    }

    /// Send one ICMP echo to `target` out of `iface` (unbound when empty) and
    /// wait at most `timeout_ms` for the reply: `Ok` when it came back. The
    /// call blocks for up to that long, so the client's own timeout must be
    /// longer.
    pub fn icmp_probe(&mut self, iface: &str, target: &str, timeout_ms: u32) -> io::Result<()> {
        self.expect_ok(
            &Command::IcmpProbe {
                iface: iface.to_owned(),
                target: target.to_owned(),
                timeout_ms,
            },
            "IcmpProbe",
        )
    }

    /// Broadcast a gratuitous ARP for `ip` on `iface` (VIP takeover).
    pub fn arp_announce(&mut self, iface: &str, ip: &str) -> io::Result<()> {
        self.expect_ok(
            &Command::ArpAnnounce {
                iface: iface.to_owned(),
                ip: ip.to_owned(),
            },
            "ArpAnnounce",
        )
    }

    /// Ask the warden to open an `AF_PACKET` capture socket bound to `iface` and
    /// receive its fd over `SCM_RIGHTS`. `filter` is recorded by the warden; the
    /// agent installs the cBPF filter on the returned fd itself. Issues no
    /// privileged syscall in the agent.
    #[cfg(feature = "fd-pass")]
    pub fn pcap_open(&mut self, iface: &str, filter: &str) -> io::Result<std::os::fd::OwnedFd> {
        self.send(&Command::PcapOpen {
            iface: iface.to_owned(),
            filter: filter.to_owned(),
        })?;
        match self.recv("PcapOpen")? {
            Response::FdReady => {
                // The fd rides in its own `recvmsg`, which the receive timeout
                // bounds as well: a warden that announced the fd and then did
                // not send it must not park the agent here either.
                let result = fd_pass::recv_one_fd(&self.stream);
                self.classify("PcapOpen", "waiting for the capture socket from", result)
            }
            other => Err(unexpected("PcapOpen", &other)),
        }
    }

    /// Ask the warden to open a fanotify permission group and receive its
    /// descriptor over `SCM_RIGHTS`. The warden keeps no copy, so the group
    /// lives exactly as long as the agent holds it.
    #[cfg(feature = "fd-pass")]
    pub fn write_refusal_group(&mut self) -> io::Result<std::os::fd::OwnedFd> {
        self.send(&Command::WriteRefusalGroup)?;
        match self.recv("WriteRefusalGroup")? {
            Response::FdReady => {
                let result = fd_pass::recv_one_fd(&self.stream);
                self.classify(
                    "WriteRefusalGroup",
                    "waiting for the fanotify group from",
                    result,
                )
            }
            other => Err(unexpected("WriteRefusalGroup", &other)),
        }
    }

    /// Hand the warden the program `prog_fd`, loaded under `name`, to hold
    /// and attach from then on. The agent closes its own copies once this
    /// answers.
    #[cfg(feature = "fd-pass")]
    pub fn hold_program(&mut self, name: &str, prog_fd: std::os::fd::RawFd) -> io::Result<()> {
        use std::os::fd::AsRawFd;
        self.send(&Command::HoldProgram {
            name: name.to_owned(),
        })?;
        let sent = fd_pass::send_one_fd(self.stream.as_raw_fd(), prog_fd);
        self.classify("HoldProgram", "sending the program fd to", sent)?;
        match self.recv("HoldProgram")? {
            Response::Ok => Ok(()),
            Response::Error { message } => Err(io::Error::other(message)),
            other => Err(unexpected("HoldProgram", &other)),
        }
    }

    /// Ask the warden to attach its guard on program loads, once start-up has
    /// run every probe it assembles at run time and before it reads input.
    pub fn arm_load_guard(&mut self) -> io::Result<LoadGuard> {
        self.send(&Command::ArmLoadGuard)?;
        match self.recv("ArmLoadGuard")? {
            Response::LoadGuardState { load_guard } => Ok(load_guard),
            Response::Error { message } => Err(io::Error::other(message)),
            other => Err(unexpected("ArmLoadGuard", &other)),
        }
    }

    /// Ask the warden to attach the held program `program` to the raw
    /// tracepoint or kernel function listed for it. Returns the link fd; the
    /// agent owns it and dropping it detaches.
    #[cfg(feature = "fd-pass")]
    pub fn attach_held(&mut self, program: &str) -> io::Result<std::os::fd::OwnedFd> {
        self.send(&Command::AttachHeld {
            program: program.to_owned(),
        })?;
        match self.recv("AttachHeld")? {
            Response::FdReady => {
                let result = fd_pass::recv_one_fd(&self.stream);
                self.classify("AttachHeld", "waiting for the link fd from", result)
            }
            other => Err(unexpected("AttachHeld", &other)),
        }
    }

    /// Ask the warden to attach the held uprobe program `program` at `offset`
    /// within the ELF at `path`, entry or return as the program is listed.
    /// Returns the link fd; the agent owns it and dropping it detaches. The
    /// warden resolves `path` in its own namespaces, so a rootless agent can
    /// probe a neighbouring container's `libssl`.
    #[cfg(feature = "fd-pass")]
    pub fn attach_uprobe(
        &mut self,
        program: &str,
        path: &str,
        offset: u64,
    ) -> io::Result<std::os::fd::OwnedFd> {
        self.send(&Command::AttachUprobe {
            program: program.to_owned(),
            path: path.to_owned(),
            offset,
        })?;
        match self.recv("AttachUprobe")? {
            Response::FdReady => {
                let result = fd_pass::recv_one_fd(&self.stream);
                self.classify("AttachUprobe", "waiting for the link fd from", result)
            }
            other => Err(unexpected("AttachUprobe", &other)),
        }
    }

    /// Ask the warden to attach the agent's cgroup-type `prog_fd` (handed over
    /// `SCM_RIGHTS`) to the cgroup directory at `cgroup_path` for
    /// `attach_type`, ahead of every program already there when `head`.
    /// Returns the link fd; the agent owns it and dropping it detaches, so an
    /// agent that dies leaves no program on the cgroup.
    #[cfg(feature = "fd-pass")]
    pub fn attach_cgroup(
        &mut self,
        cgroup_path: &str,
        attach_type: u32,
        head: bool,
        prog_fd: std::os::fd::RawFd,
    ) -> io::Result<std::os::fd::OwnedFd> {
        use std::os::fd::AsRawFd;
        self.send(&Command::AttachCgroup {
            cgroup_path: cgroup_path.to_owned(),
            attach_type,
            head,
        })?;
        let sent = fd_pass::send_one_fd(self.stream.as_raw_fd(), prog_fd);
        self.classify("AttachCgroup", "sending the program fd to", sent)?;
        match self.recv("AttachCgroup")? {
            Response::FdReady => {
                let result = fd_pass::recv_one_fd(&self.stream);
                self.classify("AttachCgroup", "waiting for the link fd from", result)
            }
            other => Err(unexpected("AttachCgroup", &other)),
        }
    }

    /// Ask the warden to attach the agent's TC `prog_fd` (handed over
    /// `SCM_RIGHTS`) on `iface`'s TCX ingress or egress hook inside the network
    /// namespace of process `pid`, a pod's. Returns the link fd; the agent owns
    /// it and dropping it detaches.
    #[cfg(feature = "fd-pass")]
    pub fn attach_tcx_in_netns(
        &mut self,
        pid: u32,
        iface: &str,
        egress: bool,
        prog_fd: std::os::fd::RawFd,
    ) -> io::Result<std::os::fd::OwnedFd> {
        use std::os::fd::AsRawFd;
        self.send(&Command::AttachTcxInNetns {
            pid,
            iface: iface.to_owned(),
            egress,
        })?;
        let sent = fd_pass::send_one_fd(self.stream.as_raw_fd(), prog_fd);
        self.classify("AttachTcxInNetns", "sending the program fd to", sent)?;
        match self.recv("AttachTcxInNetns")? {
            Response::FdReady => {
                let result = fd_pass::recv_one_fd(&self.stream);
                self.classify("AttachTcxInNetns", "waiting for the link fd from", result)
            }
            other => Err(unexpected("AttachTcxInNetns", &other)),
        }
    }
}

/// Was an error caused by the warden's connection going away (so a reconnect is
/// worth attempting), as opposed to a genuine application error?
fn is_connection_lost(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::NotConnected
            | io::ErrorKind::UnexpectedEof
    )
}

/// A [`WardenClient`] that survives the warden restarting underneath it.
///
/// The warden is expected to be supervised (native sidecar / systemd) and may
/// bounce independently of the agent. The hot event path is unaffected - the
/// agent holds the ring-buffer fds directly and the pinned kernel objects outlive
/// the warden - but every control call crosses the socket, so a bounce breaks the
/// connection. This wrapper reconnects lazily and, on a connection-loss error,
/// drops the dead client, re-handshakes, and retries the call exactly once. A
/// warden that is still down surfaces a clear `io::Error` rather than hanging.
pub struct ReconnectingClient {
    path: PathBuf,
    client: Option<WardenClient>,
    timeout: Duration,
}

impl ReconnectingClient {
    /// Bind to a warden socket path. Does not connect until the first call (the
    /// warden may legitimately start after the agent).
    #[must_use]
    pub fn new<P: Into<PathBuf>>(path: P) -> Self {
        Self::with_timeout(path, CALL_TIMEOUT)
    }

    /// Bind with an explicit per-call timeout instead of [`CALL_TIMEOUT`].
    #[must_use]
    pub fn with_timeout<P: Into<PathBuf>>(path: P, timeout: Duration) -> Self {
        Self {
            path: path.into(),
            client: None,
            timeout,
        }
    }

    /// (Re)establish the connection.
    fn reconnect(&mut self) -> io::Result<()> {
        self.client = Some(WardenClient::connect_with_timeout(
            &self.path,
            self.timeout,
        )?);
        Ok(())
    }

    /// Run `op` against a live client, reconnecting + retrying once on a
    /// connection-loss error. `op` may be called twice, so it must be replayable.
    fn with_retry<T, F>(&mut self, mut op: F) -> io::Result<T>
    where
        F: FnMut(&mut WardenClient) -> io::Result<T>,
    {
        if self.client.is_none() {
            self.reconnect()?;
        }
        let first = op(self
            .client
            .as_mut()
            .expect("client present after reconnect"));
        match first {
            Err(e) if is_connection_lost(&e) => {
                self.client = None;
                self.reconnect()?;
                let second = op(self
                    .client
                    .as_mut()
                    .expect("client present after reconnect"));
                self.drop_if_timed_out();
                second
            }
            // A timeout is not retried: the answer to the call that timed out may
            // still be in flight, so replaying would read it as the reply to the
            // second call. The connection is dropped instead, and the next call
            // starts a fresh one.
            other => {
                self.drop_if_timed_out();
                other
            }
        }
    }

    /// Drop a connection that a timeout left out of sync, so the next call
    /// reconnects rather than reading a stale answer.
    fn drop_if_timed_out(&mut self) {
        if self.client.as_ref().is_some_and(WardenClient::timed_out) {
            self.client = None;
        }
    }

    /// Read the kernel conntrack table.
    pub fn conntrack_dump(&mut self) -> io::Result<Vec<u8>> {
        self.with_retry(WardenClient::conntrack_dump)
    }

    /// List the distinct filesystem roots through the warden, reconnecting
    /// if it bounced. A read, so replaying it is harmless.
    pub fn file_roots(&mut self) -> io::Result<Vec<FileRoot>> {
        self.with_retry(WardenClient::file_roots)
    }

    /// Read a piece of a package database inside the root of `pid` through
    /// the warden, reconnecting if it bounced. A read, so replaying it is
    /// harmless.
    pub fn read_rooted_file(
        &mut self,
        pid: u32,
        file: &RootedFile,
        offset: u64,
        len: u32,
    ) -> io::Result<RootedRead> {
        self.with_retry(|c| c.read_rooted_file(pid, file.clone(), offset, len))
    }

    /// Read one Podman container's record through the warden, reconnecting
    /// if it bounced. A read, so replaying it is harmless.
    pub fn read_podman_record(
        &mut self,
        uid: Option<u32>,
        store: &str,
        id: &str,
    ) -> io::Result<PodmanStoreRead> {
        self.with_retry(|c| c.read_podman_record(uid, store, id))
    }

    /// Read the build information of every running Go executable through
    /// the warden, reconnecting if it bounced. A read, so replaying it is
    /// harmless.
    pub fn go_executables(&mut self) -> io::Result<GoExecutableScan> {
        self.with_retry(WardenClient::go_executables)
    }

    /// List every process and read the mappings of those not in `known`,
    /// reconnecting if the warden bounced. A read, so replaying it is
    /// harmless.
    pub fn process_mappings(&mut self, known: &[ProcessStamp]) -> io::Result<MappingScan> {
        self.with_retry(|c| c.process_mappings(known))
    }

    /// Read one TCX hook's program ids in run order, reconnecting if the
    /// warden bounced. A read, so replaying it is harmless.
    pub fn tcx_chain(&mut self, iface: &str, egress: bool) -> io::Result<Vec<u32>> {
        self.with_retry(|c| c.tcx_chain(iface, egress))
    }

    /// Read the threads blocked on permission events through the warden,
    /// reconnecting if it bounced. A read, so replaying it is harmless.
    pub fn opener_readings(&mut self, tids: &[u32]) -> io::Result<Vec<OpenerReading>> {
        self.with_retry(|c| c.opener_readings(tids))
    }

    /// Name one process's executable through the warden, reconnecting if it
    /// bounced. A read, so replaying it is harmless.
    pub fn read_executable(&mut self, pid: u32) -> io::Result<Option<ExecutableIdentity>> {
        self.with_retry(|c| c.read_executable(pid))
    }

    /// Read one process's facts through the warden, reconnecting if it
    /// bounced. A read, so replaying it is harmless.
    pub fn read_process_facts(&mut self, pid: u32) -> io::Result<Option<ProcessFactsReading>> {
        self.with_retry(|c| c.read_process_facts(pid))
    }

    /// Read one file service process's client through the warden,
    /// reconnecting if it bounced.
    pub fn read_served_peer(&mut self, pid: u32) -> io::Result<Option<std::net::IpAddr>> {
        self.with_retry(|c| c.read_served_peer(pid))
    }

    /// List the processes writing to a set of file servers through the
    /// warden, reconnecting if it bounced. A read, so replaying it is
    /// harmless.
    pub fn read_share_writers(&mut self, servers: &[std::net::IpAddr]) -> io::Result<Vec<u32>> {
        self.with_retry(|c| c.read_share_writers(servers))
    }

    /// Open one process's executable through the warden, reconnecting if it
    /// bounced. Opening read-only twice leaves nothing behind.
    #[cfg(feature = "fd-pass")]
    pub fn open_executable(&mut self, pid: u32) -> io::Result<std::os::fd::OwnedFd> {
        self.with_retry(|c| c.open_executable(pid))
    }

    /// Connect to one user's rootless Podman API through the warden,
    /// reconnecting if it bounced. A connection opened twice is two
    /// connections, each closed by whoever holds it.
    #[cfg(feature = "fd-pass")]
    pub fn connect_podman(&mut self, uid: u32) -> io::Result<std::os::fd::OwnedFd> {
        self.with_retry(|c| c.connect_podman(uid))
    }

    /// Open a relay to a runtime root runs through the warden, reconnecting
    /// if it bounced. A relay opened twice is two relays, each closed by
    /// whoever holds it.
    #[cfg(feature = "fd-pass")]
    pub fn connect_root_runtime(
        &mut self,
        runtime: RootRuntime,
    ) -> io::Result<std::os::fd::OwnedFd> {
        self.with_retry(|c| c.connect_root_runtime(runtime))
    }

    /// List every packet socket on the node through the warden, reconnecting
    /// if it bounced.
    pub fn packet_sockets(&mut self) -> io::Result<Vec<PacketSocket>> {
        self.with_retry(WardenClient::packet_sockets)
    }

    /// List every eBPF program on the network path through the warden,
    /// reconnecting if it bounced.
    pub fn network_programs(&mut self) -> io::Result<Vec<NetworkProgram>> {
        self.with_retry(WardenClient::network_programs)
    }

    /// Probe for hidden ports through the warden, reconnecting if it
    /// bounced.
    pub fn hidden_ports(&mut self, ports: &[u16]) -> io::Result<Vec<NamespacePortReading>> {
        self.with_retry(|c| c.hidden_ports(ports))
    }

    /// Name every network namespace's id through the warden, reconnecting if
    /// it bounced.
    pub fn namespace_ids(&mut self) -> io::Result<Vec<NamespaceIdReading>> {
        self.with_retry(WardenClient::namespace_ids)
    }

    /// Sweep for hidden processes through the warden, reconnecting if it
    /// bounced.
    pub fn hidden_processes(&mut self, rate: u32) -> io::Result<HiddenProcessReading> {
        self.with_retry(|c| c.hidden_processes(rate))
    }

    /// Name the warden's thread group through the connection, reconnecting
    /// if it bounced, which is exactly when the answer changes.
    pub fn identity(&mut self) -> io::Result<TaskIdentity> {
        self.with_retry(WardenClient::identity)
    }

    /// Scan `/proc` for DLP targets through the warden, reconnecting if it bounced.
    pub fn dlp_scan(&mut self) -> io::Result<Vec<DlpTarget>> {
        self.with_retry(WardenClient::dlp_scan)
    }

    /// Whether the warden measures loads into its TPM, reconnecting if it
    /// bounced.
    pub fn tpm_status(&mut self) -> io::Result<TpmStatus> {
        self.with_retry(WardenClient::tpm_status)
    }

    /// Measure `event`, reconnecting if the warden bounced. A replay after
    /// a lost connection may write the line twice; both copies are in the
    /// log and the PCR alike.
    ///
    /// # Errors
    ///
    /// See [`WardenClient::tpm_measure`].
    pub fn tpm_measure(&mut self, event: &TpmEvent) -> io::Result<u64> {
        self.with_retry(|c| c.tpm_measure(event.clone()))
    }

    /// A quote, reconnecting if the warden bounced.
    ///
    /// # Errors
    ///
    /// See [`WardenClient::tpm_quote`].
    pub fn tpm_quote(&mut self, nonce: &[u8], ima_from: u64) -> io::Result<TpmQuoteReply> {
        self.with_retry(|c| c.tpm_quote(nonce.to_vec(), ima_from))
    }

    /// The enrolment keys, reconnecting if the warden bounced.
    ///
    /// # Errors
    ///
    /// See [`WardenClient::tpm_enrolment`].
    pub fn tpm_enrolment(&mut self) -> io::Result<TpmEnrolmentReply> {
        self.with_retry(WardenClient::tpm_enrolment)
    }

    /// Activate a credential, reconnecting if the warden bounced.
    ///
    /// # Errors
    ///
    /// See [`WardenClient::tpm_activate_credential`].
    pub fn tpm_activate_credential(
        &mut self,
        credential_blob: &[u8],
        encrypted_secret: &[u8],
    ) -> io::Result<Vec<u8>> {
        self.with_retry(|c| {
            c.tpm_activate_credential(credential_blob.to_vec(), encrypted_secret.to_vec())
        })
    }

    /// Issue an opaque extension command through the warden, reconnecting if it
    /// bounced. The closure re-clones `payload` because `with_retry` may replay it.
    pub fn extension(&mut self, kind: &str, payload: &[u8]) -> io::Result<Vec<u8>> {
        self.with_retry(|c| c.extension(kind, payload.to_vec()))
    }

    /// Watch the filesystems holding `paths`, reconnecting if the warden
    /// bounced. Replayable: the watch belongs to the connection, so a watch
    /// opened on a connection that died went with it.
    pub fn fim_open(&mut self, paths: &[String]) -> io::Result<Vec<FimMark>> {
        self.with_retry(|c| c.fim_open(paths.to_vec()))
    }

    /// Read the watch's changes. After a reconnect the new connection holds
    /// no watch and the warden says so, which is the caller's cue to open it
    /// again.
    pub fn fim_read(&mut self, max_wait_ms: u32) -> io::Result<(Vec<FimEvent>, bool)> {
        self.with_retry(|c| c.fim_read(max_wait_ms))
    }

    /// Read what each path names on a watched filesystem.
    pub fn fim_facts(
        &mut self,
        paths: &[String],
        max_hash_bytes: u64,
    ) -> io::Result<Vec<FimFacts>> {
        self.with_retry(|c| c.fim_facts(paths.to_vec(), max_hash_bytes))
    }

    /// Plant and watch canaries. After a reconnect the new connection holds
    /// no watch, and the warden says so.
    pub fn fim_canaries(&mut self, paths: &[String]) -> io::Result<Vec<FimCanary>> {
        self.with_retry(|c| c.fim_canaries(paths.to_vec()))
    }

    /// Tear down a single conntrack flow.
    pub fn conntrack_delete(&mut self, tuple: &ConntrackTuple) -> io::Result<()> {
        self.with_retry(|c| c.conntrack_delete(tuple.clone()))
    }

    /// Flush the whole conntrack table.
    pub fn conntrack_flush(&mut self) -> io::Result<()> {
        self.with_retry(WardenClient::conntrack_flush)
    }

    /// Write one established TCP flow into the conntrack table.
    pub fn conntrack_restore(&mut self, restore: &ConntrackRestore) -> io::Result<()> {
        self.with_retry(|c| c.conntrack_restore(restore.clone()))
    }

    /// Write the conntrack settings, reconnecting if the warden bounced.
    /// Writing the same values twice leaves the kernel as one write would.
    pub fn conntrack_settings(&mut self, settings: &[(ConntrackSysctl, u64)]) -> io::Result<()> {
        self.with_retry(|c| c.conntrack_settings(settings.to_vec()))
    }

    /// Replace the main table's default route.
    pub fn route_add(&mut self, route: &RouteSpec) -> io::Result<()> {
        self.with_retry(|c| c.route_add(route.clone()))
    }

    /// Write the routing policies' `plan`. Writing it twice leaves the kernel
    /// as one write would.
    pub fn policy_routing_apply(&mut self, plan: &PolicyRouting) -> io::Result<()> {
        self.with_retry(|c| c.policy_routing_apply(plan.clone()))
    }

    /// Put `fq` at the root of `iface`. Replacing it twice leaves the
    /// interface as one replace would.
    pub fn install_fq(&mut self, iface: &str) -> io::Result<()> {
        self.with_retry(|c| c.install_fq(iface))
    }

    /// Broadcast a gratuitous ARP for `ip` on `iface`.
    pub fn arp_announce(&mut self, iface: &str, ip: &str) -> io::Result<()> {
        self.with_retry(|c| c.arp_announce(iface, ip))
    }

    /// Probe `target` out of `iface` with one ICMP echo.
    pub fn icmp_probe(&mut self, iface: &str, target: &str, timeout_ms: u32) -> io::Result<()> {
        self.with_retry(|c| c.icmp_probe(iface, target, timeout_ms))
    }

    /// Open a capture socket on `iface`, reconnecting if the warden bounced.
    #[cfg(feature = "fd-pass")]
    pub fn pcap_open(&mut self, iface: &str, filter: &str) -> io::Result<std::os::fd::OwnedFd> {
        self.with_retry(|c| c.pcap_open(iface, filter))
    }

    /// Hand a program to the warden, reconnecting if it bounced. A hold
    /// replaces one of the same name, so a replay is harmless.
    #[cfg(feature = "fd-pass")]
    pub fn hold_program(&mut self, name: &str, prog_fd: std::os::fd::RawFd) -> io::Result<()> {
        self.with_retry(|c| c.hold_program(name, prog_fd))
    }

    /// Attach the guard on program loads, reconnecting if the warden
    /// bounced.
    pub fn arm_load_guard(&mut self) -> io::Result<LoadGuard> {
        self.with_retry(WardenClient::arm_load_guard)
    }

    /// Attach a held program to its listed target, reconnecting if the
    /// warden bounced.
    #[cfg(feature = "fd-pass")]
    pub fn attach_held(&mut self, program: &str) -> io::Result<std::os::fd::OwnedFd> {
        self.with_retry(|c| c.attach_held(program))
    }

    /// Attach a held uprobe program, reconnecting if the warden bounced.
    #[cfg(feature = "fd-pass")]
    pub fn attach_uprobe(
        &mut self,
        program: &str,
        path: &str,
        offset: u64,
    ) -> io::Result<std::os::fd::OwnedFd> {
        self.with_retry(|c| c.attach_uprobe(program, path, offset))
    }

    /// Attach a cgroup program through the warden, reconnecting if it
    /// bounced. `prog_fd` is the same descriptor on a retry, so the call is
    /// replayable.
    #[cfg(feature = "fd-pass")]
    pub fn attach_cgroup(
        &mut self,
        cgroup_path: &str,
        attach_type: u32,
        head: bool,
        prog_fd: std::os::fd::RawFd,
    ) -> io::Result<std::os::fd::OwnedFd> {
        self.with_retry(|c| c.attach_cgroup(cgroup_path, attach_type, head, prog_fd))
    }

    /// Pin a link through the warden, reconnecting if it bounced. A pin
    /// replaces one of the same name, so a replay is harmless.
    #[cfg(feature = "fd-pass")]
    pub fn pin_link(&mut self, name: &str, link_fd: std::os::fd::RawFd) -> io::Result<()> {
        self.with_retry(|c| c.pin_link(name, link_fd))
    }

    /// Name the pinned links, reconnecting if the warden bounced.
    pub fn pinned_links(&mut self) -> io::Result<Vec<String>> {
        self.with_retry(WardenClient::pinned_links)
    }

    /// Open one pinned link, reconnecting if the warden bounced.
    #[cfg(feature = "fd-pass")]
    pub fn open_pinned_link(&mut self, name: &str) -> io::Result<std::os::fd::OwnedFd> {
        self.with_retry(|c| c.open_pinned_link(name))
    }

    /// Remove pinned links, reconnecting if the warden bounced.
    pub fn unpin_links(&mut self, names: &[String]) -> io::Result<()> {
        self.with_retry(|c| c.unpin_links(names))
    }

    /// Attach a TC program inside a pod's namespace through the warden,
    /// reconnecting if it bounced. Replayable for the same reason a cgroup
    /// attach is: a link the warden made on a connection that died went with
    /// the warden's copy of its fd.
    #[cfg(feature = "fd-pass")]
    pub fn attach_tcx_in_netns(
        &mut self,
        pid: u32,
        iface: &str,
        egress: bool,
        prog_fd: std::os::fd::RawFd,
    ) -> io::Result<std::os::fd::OwnedFd> {
        self.with_retry(|c| c.attach_tcx_in_netns(pid, iface, egress, prog_fd))
    }
}

/// `SCM_RIGHTS` fd receive - the sole `unsafe`/`libc` in this crate, compiled only
/// under the `fd-pass` feature.
#[cfg(feature = "fd-pass")]
mod fd_pass {
    use std::io;
    use std::mem;
    use std::os::fd::{FromRawFd, OwnedFd, RawFd};
    use std::os::unix::net::UnixStream;
    use std::ptr;

    /// Send exactly one fd alongside a single sentinel byte - the wire shape the
    /// warden expects for an inbound fd (mirrors its `Delegate` fs-fd receive).
    pub fn send_one_fd(sock: RawFd, fd: RawFd) -> io::Result<()> {
        let mut byte = [0u8; 1];
        let mut iov = libc::iovec {
            iov_base: byte.as_mut_ptr().cast(),
            iov_len: byte.len(),
        };
        // SAFETY: `CMSG_SPACE` is arithmetic on its argument and reads no memory;
        // it sizes the control buffer for exactly one fd.
        let mut cbuf = [0u8; unsafe { libc::CMSG_SPACE(mem::size_of::<RawFd>() as u32) } as usize];
        // SAFETY: `msghdr` is plain old data, for which all-zero is a valid empty header.
        let mut msg: libc::msghdr = unsafe { mem::zeroed() };
        msg.msg_iov = ptr::from_mut(&mut iov);
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr().cast();
        msg.msg_controllen = cbuf.len() as _;
        // SAFETY: `cmsg` points into the valid `cbuf` local; we fill exactly one
        // `SCM_RIGHTS` header carrying `fd`.
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(ptr::from_ref(&msg));
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(mem::size_of::<RawFd>() as u32) as _;
            ptr::copy_nonoverlapping(
                ptr::from_ref(&fd).cast(),
                libc::CMSG_DATA(cmsg),
                mem::size_of::<RawFd>(),
            );
        }
        // SAFETY: `msg` points at the valid `iov`/`cbuf` locals above.
        let n = unsafe { libc::sendmsg(sock, ptr::from_ref(&msg), 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Receive exactly one fd, sent by the warden alongside a single sentinel byte.
    pub fn recv_one_fd(stream: &UnixStream) -> io::Result<OwnedFd> {
        use std::os::fd::AsRawFd;

        let mut byte = [0u8; 1];
        let mut iov = libc::iovec {
            iov_base: byte.as_mut_ptr().cast(),
            iov_len: byte.len(),
        };
        // SAFETY: `CMSG_SPACE` is arithmetic on its argument and reads no memory;
        // it sizes the control buffer for exactly one fd.
        let mut cbuf = [0u8; unsafe { libc::CMSG_SPACE(mem::size_of::<RawFd>() as u32) } as usize];
        // SAFETY: `msghdr` is plain old data, for which all-zero is a valid empty header.
        let mut msg: libc::msghdr = unsafe { mem::zeroed() };
        msg.msg_iov = ptr::from_mut(&mut iov);
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr().cast();
        msg.msg_controllen = cbuf.len() as _;

        // SAFETY: `msg` points at the valid `iov`/`cbuf` locals above.
        let n = unsafe { libc::recvmsg(stream.as_raw_fd(), ptr::from_mut(&mut msg), 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if msg.msg_flags & libc::MSG_CTRUNC != 0 {
            // The kernel dropped the fd because the control buffer was too small;
            // never act on a partial/forged fd set.
            return Err(io::Error::other("ring-buffer fd was truncated in transit"));
        }
        // SAFETY: walk the well-formed control buffer the kernel just filled.
        let fd = unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(ptr::from_ref(&msg));
            if cmsg.is_null()
                || (*cmsg).cmsg_level != libc::SOL_SOCKET
                || (*cmsg).cmsg_type != libc::SCM_RIGHTS
            {
                return Err(io::Error::other("no SCM_RIGHTS fd in warden reply"));
            }
            let mut raw: RawFd = -1;
            ptr::copy_nonoverlapping(
                libc::CMSG_DATA(cmsg),
                ptr::from_mut(&mut raw).cast(),
                mem::size_of::<RawFd>(),
            );
            raw
        };
        if fd < 0 {
            return Err(io::Error::other("warden returned an invalid fd"));
        }
        // SAFETY: `fd` is a fresh descriptor the kernel just installed; we own it.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
}

#[cfg(test)]
mod tpm_tests {
    use super::*;

    #[test]
    fn a_tpm_command_answered_with_the_status_is_read_back_as_not_ready() {
        let status = TpmStatus::Ready {
            pcr: 13,
            log_full: true,
            executable_in_ima: false,
        };
        let err = tpm_unexpected(
            "TpmMeasure",
            &Response::TpmStatus {
                status: status.clone(),
            },
        );
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        let inner = err
            .get_ref()
            .and_then(|e| e.downcast_ref::<TpmNotReady>())
            .expect("TpmNotReady");
        assert_eq!(inner, &TpmNotReady(status));
        let other = tpm_unexpected(
            "TpmQuote",
            &Response::Error {
                message: "quote: TPM_RC_HANDLE".into(),
            },
        );
        assert_eq!(other.kind(), io::ErrorKind::Other);
        assert!(other.to_string().starts_with("TpmQuote: "));
    }
}

#[cfg(test)]
mod timeout_tests {
    use super::{CALL_TIMEOUT, ReconnectingClient, WardenClient};
    use ebpfsentinel_warden_proto::{Command, PROTOCOL_VERSION, Response, read_frame, write_frame};
    use std::os::unix::net::UnixListener;
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    /// Short enough to keep the suite quick, long enough that a loaded machine
    /// does not make the handshake itself time out.
    const TEST_TIMEOUT: Duration = Duration::from_millis(250);

    /// A warden that handshakes and then answers nothing - what a warden wedged
    /// in a child process looks like from the client side. Returns the count of
    /// connections it has accepted, so a test can see a reconnect happen.
    fn silent_warden(path: &Path) -> Arc<AtomicUsize> {
        let listener = UnixListener::bind(path).expect("bind the test warden socket");
        let accepted = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&accepted);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                seen.fetch_add(1, Ordering::SeqCst);
                // Each connection is held in its own thread, so a second client
                // is served while the first is still waiting on nothing.
                std::thread::spawn(move || {
                    let Ok(Command::Hello { version }) = read_frame::<_, Command>(&mut stream)
                    else {
                        return;
                    };
                    let _ = write_frame(&mut stream, &Response::HelloOk { version });
                    assert_eq!(version, PROTOCOL_VERSION);
                    // Hold the connection open and say nothing at all.
                    std::thread::sleep(Duration::from_secs(10));
                });
            }
        });
        accepted
    }

    #[test]
    fn the_default_timeout_is_a_timeout_the_socket_accepts() {
        // `SO_RCVTIMEO` reads a zero timeout as "block forever", so a zero
        // constant would silently restore the behaviour this bounds.
        assert!(CALL_TIMEOUT > Duration::ZERO);
    }

    #[test]
    fn a_call_the_warden_never_answers_times_out_and_names_itself() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock = dir.path().join("warden.sock");
        let _accepted = silent_warden(&sock);

        let mut client =
            WardenClient::connect_with_timeout(&sock, TEST_TIMEOUT).expect("handshake");
        let err = client
            .conntrack_dump()
            .expect_err("the warden answers nothing");

        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        let msg = err.to_string();
        assert!(
            msg.contains("ConntrackDump"),
            "the error must say which call timed out, got: {msg}"
        );
        assert!(
            msg.contains("timed out waiting for an answer"),
            "the error must say what it was waiting for, got: {msg}"
        );
        assert!(client.timed_out(), "the connection is no longer usable");

        let second = client
            .conntrack_flush()
            .expect_err("a connection out of sync is not reused");
        assert!(
            second.to_string().contains("abandoned"),
            "a later call must say the connection was abandoned, got: {second}"
        );
    }

    #[test]
    fn a_timed_out_connection_is_replaced_rather_than_reused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock = dir.path().join("warden.sock");
        let accepted = silent_warden(&sock);

        let mut client = ReconnectingClient::with_timeout(&sock, TEST_TIMEOUT);
        let first = client.conntrack_dump().expect_err("nothing is answered");
        assert_eq!(first.kind(), std::io::ErrorKind::TimedOut);

        // The second call must not be answered by the first call's reply, so it
        // starts a connection of its own rather than reusing the stale one.
        let second = client.conntrack_dump().expect_err("nothing is answered");
        assert_eq!(second.kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            2,
            "a timed-out connection must be dropped and replaced"
        );
    }
}

/// Turn an off-protocol or `Error` response into an `io::Error`.
fn unexpected(op: &str, resp: &Response) -> io::Error {
    match resp {
        Response::Error { message } => io::Error::other(format!("{op}: {message}")),
        Response::Unimplemented => {
            io::Error::other(format!("{op}: not implemented by this warden build"))
        }
        // The warden reads its policy once, when it starts, from the same
        // configuration the agent reads: a setting turned on since then is
        // refused until the warden is restarted.
        Response::Refused { family, reason } => io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{op}: refused by the warden's policy ({family}): {reason}; \
                 the warden reads its policy when it starts, restart it after changing this setting"
            ),
        ),
        other => io::Error::other(format!("{op}: unexpected response {other:?}")),
    }
}

#[cfg(all(test, feature = "fd-pass"))]
mod fd_pass_tests {
    use crate::fd_pass::recv_one_fd;
    use std::io::{Read, Write};
    use std::mem;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::net::UnixStream;
    use std::ptr;

    /// Send one fd alongside a single sentinel byte - the warden's wire shape.
    fn send_one_fd(sock: RawFd, fd: RawFd) -> bool {
        let mut byte = [0u8; 1];
        let mut iov = libc::iovec {
            iov_base: byte.as_mut_ptr().cast(),
            iov_len: byte.len(),
        };
        // SAFETY: `CMSG_SPACE` is arithmetic on its argument and reads no memory.
        let mut cbuf = [0u8; unsafe { libc::CMSG_SPACE(mem::size_of::<RawFd>() as u32) } as usize];
        // SAFETY: `msghdr` is plain old data, for which all-zero is a valid empty header.
        let mut msg: libc::msghdr = unsafe { mem::zeroed() };
        msg.msg_iov = ptr::from_mut(&mut iov);
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr().cast();
        msg.msg_controllen = cbuf.len() as _;
        // SAFETY: `cbuf` is sized by `CMSG_SPACE` for exactly one fd, so the first header and
        // its data lie inside it; `msg` and the buffers it names outlive `sendmsg`.
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(ptr::from_ref(&msg));
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(mem::size_of::<RawFd>() as u32) as _;
            ptr::copy_nonoverlapping(
                ptr::from_ref(&fd).cast(),
                libc::CMSG_DATA(cmsg),
                mem::size_of::<RawFd>(),
            );
            libc::sendmsg(sock, ptr::from_ref(&msg), 0) >= 0
        }
    }

    #[test]
    fn received_fd_refers_to_the_same_kernel_object() {
        let (sender, receiver) = UnixStream::pair().unwrap();

        // Pass the read end of a pipe across the socket.
        let mut fds = [0 as RawFd; 2];
        // SAFETY: `fds` is a live two-element array, the size `pipe` writes.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let (read_fd, write_fd) = (fds[0], fds[1]);

        assert!(send_one_fd(sender.as_raw_fd(), read_fd));
        let received: OwnedFd = recv_one_fd(&receiver).expect("recv fd");

        // Drop our copy of the original read end; the received fd must still read
        // bytes written to the write end - proving it is the same pipe.
        // SAFETY: `read_fd` came from `pipe` above, is owned by this test, and is not used
        // after this close.
        unsafe { libc::close(read_fd) };
        // SAFETY: `write_fd` came from `pipe` above and nothing else owns it, so the `File`
        // becomes its only owner.
        let mut writer = unsafe { std::fs::File::from_raw_fd(write_fd) };
        writer.write_all(b"hi").unwrap();
        drop(writer);

        let mut reader = std::fs::File::from(received);
        let mut buf = Vec::new();
        reader.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"hi");
    }
}
