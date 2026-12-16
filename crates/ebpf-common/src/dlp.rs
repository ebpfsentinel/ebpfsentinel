// ── Constants ───────────────────────────────────────────────────────

/// Maximum bytes of plaintext captured per SSL_write/SSL_read call.
pub const DLP_MAX_EXCERPT: usize = 4096;

/// Small DLP excerpt tier (256 bytes) - covers most HTTP request/response
/// headers, JSON API payloads, and PCI/PII pattern matches. Used when
/// `data_len ≤ 256`, saving ~94% RingBuf space vs full 4K buffer.
pub const DLP_SMALL_EXCERPT: usize = 256;

/// Direction: data was written (SSL_write).
pub const DLP_DIRECTION_WRITE: u8 = 0;
/// Direction: data was read (SSL_read).
pub const DLP_DIRECTION_READ: u8 = 1;

/// Metric index: total SSL_write events emitted.
pub const DLP_METRIC_WRITE_EVENTS: u32 = 0;
/// Metric index: total SSL_read events emitted.
pub const DLP_METRIC_READ_EVENTS: u32 = 1;
/// Metric index: probe errors (argument extraction failures, a user buffer the
/// excerpt could not be read from: that event is discarded, not sent empty).
pub const DLP_METRIC_ERRORS: u32 = 2;
/// Metric index: events dropped due to RingBuf full.
pub const DLP_METRIC_EVENTS_DROPPED: u32 = 3;
/// Metric index: total probe invocations (unconditional, first thing in each probe).
pub const DLP_METRIC_TOTAL_SEEN: u32 = 4;
/// Metric index: plaintext excerpts taken from a kernel TLS socket.
pub const DLP_METRIC_KTLS_EVENTS: u32 = 5;
/// Metric index: kernel TLS calls skipped because a uprobe on the calling
/// library already captured the same plaintext in the same syscall.
pub const DLP_METRIC_KTLS_SUPPRESSED: u32 = 6;
/// Metric index: kernel TLS calls the probe could not read - the BTF offsets
/// were never pushed, the message iterator is one of the kinds that carries
/// no user buffer (kernel vectors from `sendfile` and `splice`), or a
/// vectored call held more than `DLP_KTLS_IOVEC_SEGMENTS` segments and the
/// rest went unread.
pub const DLP_METRIC_KTLS_UNREADABLE: u32 = 7;
/// Metric index: plaintext left in the kernel because the calling task's cgroup
/// is outside the configured DLP scope. A node agent sees every container's
/// `SSL_write`, so on a shared node this counter is how an operator sees that
/// the probes are armed and the neighbours' bytes are not being read.
pub const DLP_METRIC_OUT_OF_SCOPE: u32 = 8;
/// Metric index: plaintext left in the kernel because the calling process had
/// already spent its event budget for the current window. One process writing
/// fast enough to fill the ring buffer would otherwise push every other
/// process's events out of it; this counter is how an operator sees that the
/// budget, not the ring buffer, is what stopped them.
pub const DLP_METRIC_OVER_BUDGET: u32 = 9;
/// Total number of DLP metric slots (one past the last index).
pub const DLP_METRIC_COUNT: u32 = 10;

/// Length of the window a process's event budget is counted over.
pub const DLP_PROCESS_WINDOW_NS: u64 = 1_000_000_000;

/// Events one process may emit per window when the configuration says nothing.
///
/// The 4 MiB ring buffer holds about 1,000 full events: at this rate one
/// process can fill it for a second and no longer, so a process flooding its
/// own TLS writes costs the other processes on the node one second of capture,
/// not all of it.
pub const DLP_PROCESS_BUDGET_DEFAULT: u32 = 1024;

/// Capacity of `DLP_PROCESS_BUDGET_STATE`: processes whose window is tracked.
/// An LRU map, so a node with more TLS processes than this forgets the one
/// idle longest, which then starts a fresh window.
pub const DLP_PROCESS_BUDGET_MAX_TASKS: u32 = 16384;

/// DLP captures every task's plaintext, whatever cgroup it runs in. This is
/// what a host agent is for and what a node agent must not do unasked: one
/// `libssl` inode is shared by every container that maps it, so a probe placed
/// for one workload fires for all of them.
pub const DLP_SCOPE_MODE_ALL: u32 = 0;
/// DLP captures only tasks whose cgroup, or one of its ancestors, is listed in
/// `DLP_CGROUP_ALLOW`. The filter is in the probe rather than in userspace:
/// another tenant's plaintext must never reach the agent's address space at
/// all, which is a property of where the test sits, not of what the scanner
/// does with the event afterwards.
pub const DLP_SCOPE_MODE_WORKLOADS: u32 = 1;

/// How many cgroup ancestors the scope test walks above the running task.
///
/// Allowing a workload means naming its pod or container cgroup, while
/// `bpf_get_current_cgroup_id` answers with the leaf the task actually sits in -
/// `.../kubepods-podUID.slice/cri-containerd-HASH.scope`, and deeper still for a
/// workload that nests cgroups of its own. Eight levels covers a Kubernetes
/// slice hierarchy with room to spare, and the walk stops as soon as the helper
/// answers zero.
pub const DLP_SCOPE_ANCESTOR_LEVELS: u32 = 8;

/// Capacity of `DLP_CGROUP_ALLOW`: cgroups a DLP scope may name on one node.
pub const DLP_SCOPE_MAX_CGROUPS: u32 = 4096;

/// A kernel TLS send whose plaintext was captured by a uprobe on the calling
/// library stays suppressed for at most this long. `SSL_write` reaches
/// `tls_sw_sendmsg` inside the same call, so the window only has to outlive
/// one call frame; a direct kernel TLS writer that has not been through a
/// probed library for longer than this is captured normally.
pub const DLP_KTLS_SUPPRESS_WINDOW_NS: u64 = 100_000_000;

/// The user bytes a library uprobe scanned on this thread, the only bytes a
/// kernel TLS send may be suppressed for. Value type of `DLP_UPROBE_ACTIVE`.
///
/// Suppression exists so one leak is not reported twice, once by the library
/// probe and once by the kernel one. Keyed on time alone it would be a hole: a
/// process calls `SSL_write` with anything, then sends other bytes through
/// `send()` on its kernel TLS socket inside the window, and the kernel probe
/// stands down for bytes nobody scanned. OpenSSL hands kernel TLS the
/// application's own buffer, so the bytes the kernel is asked to send lie
/// inside the range the uprobe read; anything else is scanned. A suppressed
/// send consumes its part of the range, so the same scanned bytes cannot
/// cover a second send rewritten in place.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DlpCapturedRange {
    /// First user address the uprobe scanned and no send has consumed yet.
    pub start: u64,
    /// One past the last user address the uprobe scanned.
    pub end: u64,
    /// `bpf_ktime_get_boot_ns` when the uprobe scanned it.
    pub at_ns: u64,
}

#[cfg(feature = "userspace")]
unsafe impl aya::Pod for DlpCapturedRange {}

/// The range a library uprobe scanning `len` bytes at `buf` covers, at `now`.
/// An address range that would wrap the address space covers nothing.
#[inline(always)]
pub const fn dlp_captured_range(buf: u64, len: u64, now: u64) -> DlpCapturedRange {
    match buf.checked_add(len) {
        Some(end) => DlpCapturedRange {
            start: buf,
            end,
            at_ns: now,
        },
        None => DlpCapturedRange {
            start: 0,
            end: 0,
            at_ns: now,
        },
    }
}

/// Whether a kernel TLS send of `len` user bytes at `base`, at `now`, is the
/// plaintext a library uprobe already scanned: inside the range, inside the
/// window, and not empty.
#[inline(always)]
pub const fn dlp_ktls_send_covered(
    range: &DlpCapturedRange,
    base: u64,
    len: u64,
    now: u64,
) -> bool {
    if now < range.at_ns || now - range.at_ns >= DLP_KTLS_SUPPRESS_WINDOW_NS {
        return false;
    }
    if len == 0 || base < range.start || base >= range.end {
        return false;
    }
    len <= range.end - base
}

/// Whether the uprobe scanned anything on this thread recently enough that a
/// kernel TLS send it cannot read the iterator of (a kernel vector, a page
/// queue) belongs to the same call. Nothing is emitted either way; this only
/// decides which counter the call is reported under.
#[inline(always)]
pub const fn dlp_captured_recently(range: &DlpCapturedRange, now: u64) -> bool {
    range.end > range.start && now >= range.at_ns && now - range.at_ns < DLP_KTLS_SUPPRESS_WINDOW_NS
}

/// Segments of one vectored kernel TLS call (`writev`, `sendmsg` or
/// `recvmsg` with several `struct iovec`) the probes excerpt. Each segment is
/// an event of its own, so the bound is also how many events one call may
/// spend of its process's budget; the bytes past it are counted as unreadable.
pub const DLP_KTLS_IOVEC_SEGMENTS: u64 = 8;

/// Size of `struct iovec` (a pointer and a `size_t`), fixed by the 64-bit
/// user ABI: the stride between two segments of a vectored iterator.
pub const DLP_IOVEC_SIZE: u64 = 16;

/// Bytes of one `struct iovec` segment a kernel TLS call transfers: the
/// segment's length past the `skip` bytes the iterator already consumed,
/// capped at the `remaining` bytes the call still moves. A segment the
/// iterator has fully consumed transfers nothing.
#[inline(always)]
pub const fn dlp_iovec_take(seg_len: u64, skip: u64, remaining: u64) -> u64 {
    if seg_len <= skip {
        return 0;
    }
    let left = seg_len - skip;
    if left < remaining { left } else { remaining }
}

/// Flow provenance: the event carries no socket, so nothing is known about
/// where the plaintext went. A `SSL_write` over a plain TCP socket the probes
/// never saw is this: the alert names the process and says the destination is
/// unknown, rather than naming a destination it guessed.
pub const DLP_FLOW_SOURCE_NONE: u8 = 0;
/// Flow provenance: the five-tuple was read from the `struct sock` the kernel
/// TLS call carried in its first argument, at the moment the plaintext was
/// taken. This is the strongest identity the datapath can produce.
pub const DLP_FLOW_SOURCE_KERNEL_SOCKET: u8 = 1;
/// Flow provenance: the five-tuple came from the last socket this task was
/// seen writing through, inside `DLP_TASK_SOCKET_WINDOW_NS`. A library uprobe
/// has a buffer and no socket, so a correlated tuple is the best a userspace
/// probe can do, and it says so rather than passing itself off as a reading.
pub const DLP_FLOW_SOURCE_CORRELATED: u8 = 2;

/// Address family of a `DlpSocket`: nothing was resolved.
pub const DLP_FLOW_FAMILY_UNSPEC: u8 = 0;
/// Address family of a `DlpSocket`: `AF_INET`, as the kernel numbers it.
pub const DLP_FLOW_FAMILY_IPV4: u8 = 2;
/// Address family of a `DlpSocket`: `AF_INET6`, as the kernel numbers it.
pub const DLP_FLOW_FAMILY_IPV6: u8 = 10;

/// IP protocol carried by a `DlpSocket`. Every TLS flow the probes see is a
/// stream socket, and kernel TLS exists on TCP alone, so the value is a
/// constant of the datapath rather than a bitfield read out of `struct sock`.
pub const DLP_FLOW_PROTOCOL_TCP: u8 = 6;

/// How long a socket recorded against a task stays usable as a correlation.
///
/// The kernel TLS probes record the socket they were called on; a library
/// uprobe firing for the same write is in the same syscall, so the window only
/// has to outlive one call frame. Past it the recording is stale and the event
/// goes out with no flow rather than with the destination of an older write.
pub const DLP_TASK_SOCKET_WINDOW_NS: u64 = 100_000_000;

/// Capacity of `DLP_TASK_SOCKET`: tasks whose last socket is remembered. An
/// LRU map, so a busier node evicts the oldest rather than refusing an insert.
pub const DLP_TASK_SOCKET_MAX_TASKS: u32 = 16384;

/// How long a socket written by the socket-attribution join stays usable.
///
/// The correlation window above bounds a guess about one syscall: the library
/// uprobe and the kernel TLS probe fire inside the same call frame, so a
/// recording older than that frame is about a different write. The join is a
/// different claim. A `sockops` program records the socket at the moment the
/// connection is established, reading the tuple off the kernel's own socket,
/// and that tuple stays true for as long as the connection lives - which for
/// TLS is usually minutes, not milliseconds. Ageing it on the syscall window
/// would throw away the destination of every long-lived connection, which is
/// most of them.
///
/// It is the identity window of the attribution table, so a socket and the
/// task that opened it stop being readable at the same moment rather than one
/// outliving the other.
pub const DLP_JOINED_SOCKET_WINDOW_NS: u64 = crate::attribution::ATTRIBUTION_IDENTITY_TTL_NS;

/// Byte offsets of the kernel message-iterator fields the kernel TLS probes
/// read, resolved from the running kernel's vmlinux BTF by userspace and
/// pushed into `KTLS_ITER_OFFSETS`.
///
/// The Rust `bpfel` target emits no CO-RE relocations, so a kernel struct
/// member cannot be relocated at load the way a clang-built program's can -
/// and `struct iov_iter` is exactly the kind of layout that moves between
/// releases. Resolving the offsets in userspace and handing them to the
/// program is the same answer the conntrack datapath reached for `nf_conn`.
///
/// `__ubuf_iovec` and `__iov` are overlaid in one anonymous union, so a single
/// offset addresses both: the flat user buffer of an `ITER_UBUF` iterator and
/// the `struct iovec` pointer of an `ITER_IOVEC` one. `count` is overlaid on
/// that iovec's `iov_len`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KtlsIterOffsets {
    /// Byte offset of `msghdr.msg_iter`.
    pub msg_iter: u32,
    /// Byte offset of `iov_iter.iter_type`.
    pub iter_type: u32,
    /// Byte offset of `iov_iter.iov_offset`.
    pub iov_offset: u32,
    /// Byte offset of `iov_iter.__ubuf_iovec`, which `__iov` is overlaid on.
    pub iov_union: u32,
    /// Byte offset of `iov_iter.count`.
    pub count: u32,
    /// Byte offset of `iovec.iov_base`.
    pub iovec_base: u32,
    /// Byte offset of `iovec.iov_len`.
    pub iovec_len: u32,
    /// `enum iter_type` discriminant of `ITER_UBUF` on this kernel.
    pub iter_ubuf: u8,
    /// `enum iter_type` discriminant of `ITER_IOVEC` on this kernel.
    pub iter_iovec: u8,
    /// 1 = offsets resolved and valid, 0 = not yet populated. The probes read
    /// nothing at all while this is 0, rather than reading at offset zero.
    pub valid: u8,
    pub _pad: u8,
}

#[cfg(feature = "userspace")]
unsafe impl aya::Pod for KtlsIterOffsets {}

// ── Types ───────────────────────────────────────────────────────────

/// Byte offsets of the `struct sock` members the kernel TLS probes read,
/// resolved from the running kernel's vmlinux BTF by userspace and pushed into
/// `SOCK_OFFSETS`.
///
/// Same reason as `KtlsIterOffsets`: the Rust `bpfel` target emits no CO-RE
/// relocations, so a kernel struct member cannot be relocated at load. The
/// address members live in the anonymous `struct sock_common __sk_common` at
/// the head of `struct sock`, and the two address pairs are overlaid on each
/// other by family, which is why the family is read before either.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SockOffsets {
    /// Byte offset of `sock.__sk_common` (zero on every kernel seen so far,
    /// read rather than assumed).
    pub sk_common: u32,
    /// Byte offset of `sock_common.skc_rcv_saddr`, the local IPv4 address.
    pub skc_rcv_saddr: u32,
    /// Byte offset of `sock_common.skc_daddr`, the peer IPv4 address.
    pub skc_daddr: u32,
    /// Byte offset of `sock_common.skc_num`, the local port in host order.
    pub skc_num: u32,
    /// Byte offset of `sock_common.skc_dport`, the peer port in network order.
    pub skc_dport: u32,
    /// Byte offset of `sock_common.skc_family`.
    pub skc_family: u32,
    /// Byte offset of `sock_common.skc_v6_rcv_saddr`, the local IPv6 address.
    pub skc_v6_rcv_saddr: u32,
    /// Byte offset of `sock_common.skc_v6_daddr`, the peer IPv6 address.
    pub skc_v6_daddr: u32,
    /// 1 = offsets resolved and valid, 0 = not yet populated. The probes read
    /// nothing at all while this is 0, so an event then carries no flow.
    pub valid: u8,
    pub _pad: [u8; 3],
}

#[cfg(feature = "userspace")]
unsafe impl aya::Pod for SockOffsets {}

/// The socket a DLP event was taken from, as the probe could read it.
///
/// Addresses follow the convention the rest of the datapath uses: IPv4 sits in
/// word 0 as the host-order value of the big-endian address and the other three
/// words are zero; IPv6 is four host-order words. Ports are host order. A
/// `source` of `DLP_FLOW_SOURCE_NONE` means every other field is zero and the
/// event carries no destination at all.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DlpSocket {
    /// Local address, four words, see the type's own note on encoding.
    pub src_addr: [u32; 4],
    /// Peer address, same encoding.
    pub dst_addr: [u32; 4],
    /// Local port, host order.
    pub src_port: u16,
    /// Peer port, host order.
    pub dst_port: u16,
    /// `DLP_FLOW_FAMILY_*`.
    pub family: u8,
    /// IP protocol, `DLP_FLOW_PROTOCOL_TCP` wherever a socket was read.
    pub protocol: u8,
    /// `DLP_FLOW_SOURCE_*`: how the probe came by this tuple.
    pub source: u8,
    pub _pad: u8,
}

#[cfg(feature = "userspace")]
unsafe impl aya::Pod for DlpSocket {}

/// The last socket a task was seen writing through, with the moment it was
/// recorded. Value type of `DLP_TASK_SOCKET`, the map a library uprobe reads to
/// correlate its buffer with a destination.
///
/// This is also the slot the socket-attribution hook fills later: it widens who
/// writes the map, never what the event carries, so the event shape does not
/// move again when a `sockops` or `cgroup/connect` program starts recording
/// plain TCP sockets here too.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DlpTaskSocket {
    /// The socket, already in the shape the event carries.
    pub socket: DlpSocket,
    /// `bpf_ktime_get_ns` when the socket was recorded.
    pub at_ns: u64,
    /// How many different connections the socket-attribution join has seen
    /// this thread establish while its last one was still live, saturating.
    /// Zero on a kernel TLS correlation, which counts nothing.
    ///
    /// The join keeps one socket per thread, the last one established. A
    /// thread holding one connection is named exactly; a thread multiplexing
    /// several (an event loop, a connection pool) is handed whichever it
    /// opened last, which for any given write may be another peer. Past one,
    /// the tuple is still the best guess the datapath has, so it is kept, but
    /// it goes out as a correlation rather than as a reading.
    pub connections: u32,
    pub _padding: u32,
}

#[cfg(feature = "userspace")]
unsafe impl aya::Pod for DlpTaskSocket {}

/// Whether two sockets name the same connection: the same addresses and
/// ports. Every word is folded into one difference with `^` and `|` and only
/// that is tested, so the eBPF build carries no branch per field: eleven
/// compares joined with `&&` become eleven booleans the verifier tracks one
/// by one, a path per combination, and the program then outgrows the
/// verifier's instruction budget. No `memcmp` either, which it has no helper
/// for.
#[inline(always)]
pub const fn dlp_same_connection(a: &DlpSocket, b: &DlpSocket) -> bool {
    let ports = ((a.src_port ^ b.src_port) as u32)
        | ((a.dst_port ^ b.dst_port) as u32)
        | ((a.family ^ b.family) as u32);
    let addresses = (a.src_addr[0] ^ b.src_addr[0])
        | (a.src_addr[1] ^ b.src_addr[1])
        | (a.src_addr[2] ^ b.src_addr[2])
        | (a.src_addr[3] ^ b.src_addr[3])
        | (a.dst_addr[0] ^ b.dst_addr[0])
        | (a.dst_addr[1] ^ b.dst_addr[1])
        | (a.dst_addr[2] ^ b.dst_addr[2])
        | (a.dst_addr[3] ^ b.dst_addr[3]);
    (ports | addresses) == 0
}

/// The `connections` count the socket-attribution join writes beside a socket
/// it has just seen established for a thread whose entry was `previous`.
///
/// A previous joined entry still inside `DLP_JOINED_SOCKET_WINDOW_NS` on
/// another connection means the thread holds more than one, and the count
/// grows; the same connection established again keeps it. Anything else (no
/// entry, an aged one, a kernel TLS correlation) starts over at one. A
/// sequential client that closed its first connection before opening the next
/// is counted as holding two until the first one's entry ages out: the cost
/// is an alert saying correlation where it could have said reading, never the
/// reverse.
#[inline(always)]
pub const fn dlp_joined_connections(
    previous: Option<&DlpTaskSocket>,
    socket: &DlpSocket,
    now: u64,
) -> u32 {
    let Some(previous) = previous else {
        return 1;
    };
    if previous.socket.source != DLP_FLOW_SOURCE_KERNEL_SOCKET
        || now < previous.at_ns
        || now - previous.at_ns >= DLP_JOINED_SOCKET_WINDOW_NS
    {
        return 1;
    }
    let held = if previous.connections == 0 {
        1
    } else {
        previous.connections
    };
    if dlp_same_connection(&previous.socket, socket) {
        held
    } else {
        held.saturating_add(1)
    }
}

/// The socket a library uprobe's event carries, from the thread's entry in
/// `DLP_TASK_SOCKET` read at `now`. `DLP_FLOW_SOURCE_NONE` (all zero) when the
/// entry is too old to be about this transfer.
///
/// Each writer is aged on its own clock: a kernel TLS correlation is about one
/// call frame, a joined socket about a connection. A joined socket is a
/// reading only while the thread is known to hold that one connection; once
/// the join has counted more, it is a correlation.
#[inline(always)]
pub const fn dlp_task_socket_at(entry: &DlpTaskSocket, now: u64) -> DlpSocket {
    let joined = entry.socket.source == DLP_FLOW_SOURCE_KERNEL_SOCKET;
    let window = if joined {
        DLP_JOINED_SOCKET_WINDOW_NS
    } else {
        DLP_TASK_SOCKET_WINDOW_NS
    };
    if now < entry.at_ns || now - entry.at_ns >= window {
        return DlpSocket {
            src_addr: [0; 4],
            dst_addr: [0; 4],
            src_port: 0,
            dst_port: 0,
            family: 0,
            protocol: 0,
            source: DLP_FLOW_SOURCE_NONE,
            _pad: 0,
        };
    }
    let mut socket = entry.socket;
    if joined && entry.connections > 1 {
        socket.source = DLP_FLOW_SOURCE_CORRELATED;
    }
    socket
}

/// DLP event emitted from uprobe-dlp to userspace via RingBuf.
/// Contains a header with process metadata, the socket the plaintext went
/// through where the probe could read one, and a variable-length excerpt
/// of the plaintext data captured from SSL_write or SSL_read.
/// Size: 4168 bytes (aligned to 8 bytes due to timestamp_ns/cgroup_id u64).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DlpEvent {
    /// Process ID (lower 32 bits of bpf_get_current_pid_tgid).
    pub pid: u32,
    /// Thread Group ID (upper 32 bits of bpf_get_current_pid_tgid).
    pub tgid: u32,
    /// Timestamp in nanoseconds (0 from kernel; userspace may override).
    pub timestamp_ns: u64,
    /// cgroup v2 ID from `bpf_get_current_cgroup_id`.
    /// 0 = cgroup v1 host / not available. Uprobes always run in process
    /// context so this is reliably populated on cgroup v2 systems.
    pub cgroup_id: u64,
    /// Actual number of bytes in data_excerpt (≤ DLP_MAX_EXCERPT).
    pub data_len: u32,
    /// Direction: DLP_DIRECTION_WRITE (0) or DLP_DIRECTION_READ (1).
    pub direction: u8,
    /// Explicit padding for alignment.
    pub _padding: [u8; 3],
    /// The socket the plaintext was written to or read from. `source` is
    /// `DLP_FLOW_SOURCE_NONE` when the probe had no socket to read.
    pub flow: DlpSocket,
    /// Plaintext data excerpt (zero-padded beyond data_len).
    pub data_excerpt: [u8; DLP_MAX_EXCERPT],
}

impl core::fmt::Debug for DlpEvent {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DlpEvent")
            .field("pid", &self.pid)
            .field("tgid", &self.tgid)
            .field("timestamp_ns", &self.timestamp_ns)
            .field("cgroup_id", &self.cgroup_id)
            .field("data_len", &self.data_len)
            .field("direction", &self.direction)
            .field("flow", &self.flow)
            .finish_non_exhaustive()
    }
}

/// Small DLP event (328 bytes): header + 256 bytes excerpt.
/// Used when `data_len ≤ 256`, saving ~92% RingBuf space.
/// Size: 328 bytes (aligned to 8 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DlpEventSmall {
    pub pid: u32,
    pub tgid: u32,
    pub timestamp_ns: u64,
    /// cgroup v2 ID from `bpf_get_current_cgroup_id`. See `DlpEvent`.
    pub cgroup_id: u64,
    pub data_len: u32,
    pub direction: u8,
    pub _padding: [u8; 3],
    /// The socket the plaintext was written to or read from. See `DlpEvent`.
    pub flow: DlpSocket,
    pub data_excerpt: [u8; DLP_SMALL_EXCERPT],
}

impl core::fmt::Debug for DlpEventSmall {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DlpEventSmall")
            .field("pid", &self.pid)
            .field("tgid", &self.tgid)
            .field("timestamp_ns", &self.timestamp_ns)
            .field("cgroup_id", &self.cgroup_id)
            .field("data_len", &self.data_len)
            .field("direction", &self.direction)
            .field("flow", &self.flow)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "userspace")]
unsafe impl aya::Pod for DlpEventSmall {}

/// Bytes of header in front of either event's excerpt. The reader slices an
/// event on this, so it is read off the type rather than written out: growing
/// the header moves the excerpt and the reader follows without being edited.
pub const DLP_EVENT_HEADER_SIZE: usize = core::mem::offset_of!(DlpEvent, data_excerpt);

/// The header of a whole-record event: the fields of [`DlpEvent`] in front of
/// its excerpt, at the same offsets, with no excerpt of its own.
///
/// A whole record is reserved at the size the plaintext needs rather than at
/// one of the two fixed tiers, so its bytes cannot sit in a typed array. The
/// probe writes this header at offset 0 of the reservation and the plaintext
/// right after it, which is the layout the reader already slices on
/// [`DLP_EVENT_HEADER_SIZE`]: the reader tells the three shapes apart by
/// length alone.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct DlpRecordHeader {
    pub pid: u32,
    pub tgid: u32,
    pub timestamp_ns: u64,
    /// cgroup v2 ID from `bpf_get_current_cgroup_id`. See `DlpEvent`.
    pub cgroup_id: u64,
    /// Bytes the traced call handed over, which may exceed what was read.
    pub data_len: u32,
    pub direction: u8,
    pub _padding: [u8; 3],
    /// The socket the plaintext was written to or read from. See `DlpEvent`.
    pub flow: DlpSocket,
}

/// The default and the largest plaintext a DLP probe hands to userspace in
/// one event when it reads the whole record: the plaintext ceiling of one
/// TLS record, 2^14 bytes (RFC 8446 section 5.1, RFC 5246 section 6.2.1).
pub const DLP_RECORD_MAX: u32 = 16_384;

/// The smallest whole-record size the configuration accepts: the bounded
/// copy's excerpt. A smaller ceiling would let the fallback read more than
/// the configuration allows.
pub const DLP_RECORD_MIN: u32 = DLP_MAX_EXCERPT as u32;

/// Per-task context saved at SSL_read entry, consumed at SSL_read return.
/// Stored in the SSL_READ_ARGS HashMap keyed by pid_tgid.
/// Size: 16 bytes (aligned to 8 bytes due to buf_ptr u64).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SslReadArgs {
    /// User-space buffer pointer passed to SSL_read.
    pub buf_ptr: u64,
    /// Buffer length (num argument to SSL_read).
    pub buf_len: u32,
    /// Explicit padding for alignment.
    pub _padding: u32,
}

/// Per-task context saved at `SSL_write_ex` or `SSL_read_ex` entry, consumed
/// at its return.
///
/// The `_ex` calls return 1 or 0 and hand the byte count back through a
/// `size_t *` they write before returning, so the return probe needs that
/// pointer as well as the buffer: the count is read out of the caller's
/// memory once the call has filled it.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SslExArgs {
    /// User-space buffer pointer passed to the call.
    pub buf_ptr: u64,
    /// User-space address of the `size_t` the call writes its byte count to.
    pub count_ptr: u64,
    /// Buffer length the call was given, capped at `i32::MAX` the way the
    /// `int` calls cap it.
    pub buf_len: u32,
    /// Explicit padding for alignment.
    pub _padding: u32,
}

/// The length an `SSL_write_ex` or `SSL_read_ex` call moved, from what it
/// returned and the count it wrote back, clamped to the buffer it was given.
///
/// Zero means there is nothing to read: the call failed (any return but 1,
/// where the count is left unspecified) or moved no byte. The clamp is what
/// keeps a count the caller's memory says is larger than the buffer from
/// reading past it.
#[must_use]
pub const fn dlp_ex_len(ret: i32, count: u64, buf_len: u32) -> u32 {
    if ret != 1 {
        return 0;
    }
    if count < buf_len as u64 {
        count as u32
    } else {
        buf_len
    }
}

/// The `size_t` length an `_ex` call was given, capped at what the `int`
/// calls can be given, so one excerpt length type serves both.
#[must_use]
pub const fn dlp_ex_buf_len(num: u64) -> u32 {
    if num > i32::MAX as u64 {
        i32::MAX as u32
    } else {
        num as u32
    }
}

/// One process's event count in its current budget window, keyed by tgid.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DlpProcessBudget {
    /// Boot-clock time the current window opened at.
    pub window_start_ns: u64,
    /// Events admitted since the window opened.
    pub events: u32,
    /// Explicit padding for alignment.
    pub _padding: u32,
}

/// Admit one event against a process's budget, updating its window.
///
/// `budget` zero means no budget: every event is admitted and the state is
/// left alone. A window older than `DLP_PROCESS_WINDOW_NS`, or one stamped
/// after `now` (a state written by a CPU whose clock read came later), is
/// restarted at `now` with this event as its first.
#[must_use]
pub const fn dlp_budget_admit(state: &mut DlpProcessBudget, now: u64, budget: u32) -> bool {
    if budget == 0 {
        return true;
    }
    if now < state.window_start_ns || now - state.window_start_ns >= DLP_PROCESS_WINDOW_NS {
        state.window_start_ns = now;
        state.events = 1;
        return true;
    }
    if state.events < budget {
        state.events += 1;
        return true;
    }
    false
}

// SAFETY: These types are #[repr(C)], Copy, 'static, and contain only primitive
// types with explicit padding. Safe for zero-copy eBPF map operations via aya.
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for DlpEvent {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for SslReadArgs {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for SslExArgs {}
#[cfg(feature = "userspace")]
unsafe impl aya::Pod for DlpProcessBudget {}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem;

    #[test]
    fn test_dlp_event_size() {
        assert_eq!(mem::size_of::<DlpEvent>(), 4168);
    }

    #[test]
    fn test_dlp_event_alignment() {
        assert_eq!(mem::align_of::<DlpEvent>(), 8);
    }

    #[test]
    fn test_dlp_event_field_offsets() {
        assert_eq!(mem::offset_of!(DlpEvent, pid), 0);
        assert_eq!(mem::offset_of!(DlpEvent, tgid), 4);
        assert_eq!(mem::offset_of!(DlpEvent, timestamp_ns), 8);
        assert_eq!(mem::offset_of!(DlpEvent, cgroup_id), 16);
        assert_eq!(mem::offset_of!(DlpEvent, data_len), 24);
        assert_eq!(mem::offset_of!(DlpEvent, direction), 28);
        assert_eq!(mem::offset_of!(DlpEvent, _padding), 29);
        assert_eq!(mem::offset_of!(DlpEvent, flow), 32);
        assert_eq!(mem::offset_of!(DlpEvent, data_excerpt), 72);
    }

    #[test]
    fn test_ssl_read_args_size() {
        assert_eq!(mem::size_of::<SslReadArgs>(), 16);
    }

    #[test]
    fn test_ssl_read_args_alignment() {
        assert_eq!(mem::align_of::<SslReadArgs>(), 8);
    }

    #[test]
    fn test_ssl_read_args_field_offsets() {
        assert_eq!(mem::offset_of!(SslReadArgs, buf_ptr), 0);
        assert_eq!(mem::offset_of!(SslReadArgs, buf_len), 8);
        assert_eq!(mem::offset_of!(SslReadArgs, _padding), 12);
    }

    #[test]
    fn process_budget_is_a_fixed_layout_map_value() {
        assert_eq!(mem::size_of::<DlpProcessBudget>(), 16);
        assert_eq!(mem::offset_of!(DlpProcessBudget, window_start_ns), 0);
        assert_eq!(mem::offset_of!(DlpProcessBudget, events), 8);
    }

    #[test]
    fn a_process_is_admitted_up_to_its_budget_and_no_further() {
        let mut state = DlpProcessBudget::default();
        let start = 5 * DLP_PROCESS_WINDOW_NS;
        for i in 0..3 {
            assert!(dlp_budget_admit(&mut state, start + i, 3), "event {i}");
        }
        assert!(!dlp_budget_admit(&mut state, start + 10, 3));
        assert!(!dlp_budget_admit(
            &mut state,
            start + DLP_PROCESS_WINDOW_NS - 1,
            3
        ));
        assert_eq!(state.events, 3);
    }

    #[test]
    fn a_new_window_gives_the_whole_budget_back() {
        let mut state = DlpProcessBudget::default();
        let start = 5 * DLP_PROCESS_WINDOW_NS;
        assert!(dlp_budget_admit(&mut state, start, 1));
        assert!(!dlp_budget_admit(&mut state, start + 1, 1));
        assert!(dlp_budget_admit(
            &mut state,
            start + DLP_PROCESS_WINDOW_NS,
            1
        ));
        assert_eq!(state.window_start_ns, start + DLP_PROCESS_WINDOW_NS);
        assert_eq!(state.events, 1);
    }

    #[test]
    fn a_fresh_process_opens_its_window_on_its_first_event() {
        // A new map entry reads as a window opened at boot, long past.
        let mut state = DlpProcessBudget::default();
        assert!(dlp_budget_admit(&mut state, 7 * DLP_PROCESS_WINDOW_NS, 4));
        assert_eq!(state.window_start_ns, 7 * DLP_PROCESS_WINDOW_NS);
        assert_eq!(state.events, 1);
    }

    #[test]
    fn a_window_stamped_in_the_future_restarts_rather_than_lasting() {
        let mut state = DlpProcessBudget {
            window_start_ns: 9 * DLP_PROCESS_WINDOW_NS,
            events: 4,
            _padding: 0,
        };
        assert!(dlp_budget_admit(&mut state, 8 * DLP_PROCESS_WINDOW_NS, 4));
        assert_eq!(state.events, 1);
    }

    #[test]
    fn no_budget_admits_everything_and_tracks_nothing() {
        let mut state = DlpProcessBudget::default();
        for i in 0..10_000 {
            assert!(dlp_budget_admit(&mut state, i, 0));
        }
        assert_eq!(state, DlpProcessBudget::default());
    }

    #[test]
    fn ssl_ex_args_is_a_fixed_layout_map_value() {
        assert_eq!(mem::size_of::<SslExArgs>(), 24);
        assert_eq!(mem::align_of::<SslExArgs>(), 8);
        assert_eq!(mem::offset_of!(SslExArgs, buf_ptr), 0);
        assert_eq!(mem::offset_of!(SslExArgs, count_ptr), 8);
        assert_eq!(mem::offset_of!(SslExArgs, buf_len), 16);
    }

    #[test]
    fn an_ex_call_that_failed_moved_nothing_whatever_its_count_says() {
        // On a return of 0 the count is unspecified and may hold anything the
        // caller left there.
        assert_eq!(dlp_ex_len(0, 512, 4096), 0);
        assert_eq!(dlp_ex_len(-1, 512, 4096), 0);
        assert_eq!(dlp_ex_len(2, 512, 4096), 0);
    }

    #[test]
    fn an_ex_call_that_succeeded_moved_its_count() {
        assert_eq!(dlp_ex_len(1, 512, 4096), 512);
        assert_eq!(dlp_ex_len(1, 0, 4096), 0);
    }

    #[test]
    fn an_ex_count_past_the_buffer_is_held_to_the_buffer() {
        assert_eq!(dlp_ex_len(1, 8192, 4096), 4096);
        assert_eq!(dlp_ex_len(1, u64::MAX, 4096), 4096);
    }

    #[test]
    fn an_ex_length_is_capped_where_the_int_calls_cap_it() {
        assert_eq!(dlp_ex_buf_len(4096), 4096);
        assert_eq!(dlp_ex_buf_len(i32::MAX as u64), i32::MAX as u32);
        assert_eq!(dlp_ex_buf_len(u64::MAX), i32::MAX as u32);
    }

    #[test]
    fn test_dlp_event_small_size() {
        assert_eq!(mem::size_of::<DlpEventSmall>(), 328);
    }

    #[test]
    fn test_dlp_event_small_alignment() {
        assert_eq!(mem::align_of::<DlpEventSmall>(), 8);
    }

    #[test]
    fn test_dlp_event_small_field_offsets() {
        // Header layout must match DlpEvent exactly
        assert_eq!(mem::offset_of!(DlpEventSmall, pid), 0);
        assert_eq!(mem::offset_of!(DlpEventSmall, tgid), 4);
        assert_eq!(mem::offset_of!(DlpEventSmall, timestamp_ns), 8);
        assert_eq!(mem::offset_of!(DlpEventSmall, cgroup_id), 16);
        assert_eq!(mem::offset_of!(DlpEventSmall, data_len), 24);
        assert_eq!(mem::offset_of!(DlpEventSmall, direction), 28);
        assert_eq!(mem::offset_of!(DlpEventSmall, flow), 32);
        assert_eq!(mem::offset_of!(DlpEventSmall, data_excerpt), 72);
    }

    #[test]
    fn test_dlp_event_small_header_compatible() {
        // Verify header offsets are identical between DlpEvent and DlpEventSmall
        assert_eq!(
            mem::offset_of!(DlpEvent, pid),
            mem::offset_of!(DlpEventSmall, pid)
        );
        assert_eq!(
            mem::offset_of!(DlpEvent, tgid),
            mem::offset_of!(DlpEventSmall, tgid)
        );
        assert_eq!(
            mem::offset_of!(DlpEvent, timestamp_ns),
            mem::offset_of!(DlpEventSmall, timestamp_ns)
        );
        assert_eq!(
            mem::offset_of!(DlpEvent, cgroup_id),
            mem::offset_of!(DlpEventSmall, cgroup_id)
        );
        assert_eq!(
            mem::offset_of!(DlpEvent, data_len),
            mem::offset_of!(DlpEventSmall, data_len)
        );
        assert_eq!(
            mem::offset_of!(DlpEvent, direction),
            mem::offset_of!(DlpEventSmall, direction)
        );
        assert_eq!(
            mem::offset_of!(DlpEvent, flow),
            mem::offset_of!(DlpEventSmall, flow)
        );
        assert_eq!(
            mem::offset_of!(DlpEvent, data_excerpt),
            mem::offset_of!(DlpEventSmall, data_excerpt)
        );
    }

    #[test]
    fn test_small_excerpt_constant() {
        assert_eq!(DLP_SMALL_EXCERPT, 256);
        const { assert!(DLP_SMALL_EXCERPT < DLP_MAX_EXCERPT) };
    }

    #[test]
    fn test_direction_constants() {
        assert_eq!(DLP_DIRECTION_WRITE, 0);
        assert_eq!(DLP_DIRECTION_READ, 1);
    }

    #[test]
    fn test_metric_constants() {
        assert_eq!(DLP_METRIC_WRITE_EVENTS, 0);
        assert_eq!(DLP_METRIC_READ_EVENTS, 1);
        assert_eq!(DLP_METRIC_ERRORS, 2);
        assert_eq!(DLP_METRIC_EVENTS_DROPPED, 3);
        assert_eq!(DLP_METRIC_TOTAL_SEEN, 4);
        assert_eq!(DLP_METRIC_KTLS_EVENTS, 5);
        assert_eq!(DLP_METRIC_KTLS_SUPPRESSED, 6);
        assert_eq!(DLP_METRIC_KTLS_UNREADABLE, 7);
        assert_eq!(DLP_METRIC_OUT_OF_SCOPE, 8);
        assert_eq!(DLP_METRIC_OVER_BUDGET, 9);
        assert_eq!(DLP_METRIC_COUNT, 10);
    }

    #[test]
    fn dlp_metric_count_covers_all() {
        // DLP_METRIC_COUNT must be one past the last index
        const _: () = assert!(DLP_METRIC_TOTAL_SEEN < DLP_METRIC_COUNT);
        const _: () = assert!(DLP_METRIC_KTLS_UNREADABLE < DLP_METRIC_COUNT);
        const _: () = assert!(DLP_METRIC_OUT_OF_SCOPE < DLP_METRIC_COUNT);
        const _: () = assert!(DLP_METRIC_OVER_BUDGET < DLP_METRIC_COUNT);
    }

    #[test]
    fn ktls_iter_offsets_is_a_fixed_layout_map_value() {
        // The program reads this out of an `Array` map, so its size and its
        // member offsets are part of the kernel/userspace contract.
        assert_eq!(mem::size_of::<KtlsIterOffsets>(), 32);
        assert_eq!(mem::align_of::<KtlsIterOffsets>(), 4);
        assert_eq!(mem::offset_of!(KtlsIterOffsets, msg_iter), 0);
        assert_eq!(mem::offset_of!(KtlsIterOffsets, count), 16);
        assert_eq!(mem::offset_of!(KtlsIterOffsets, iovec_len), 24);
        assert_eq!(mem::offset_of!(KtlsIterOffsets, iter_ubuf), 28);
        assert_eq!(mem::offset_of!(KtlsIterOffsets, valid), 30);
    }

    #[test]
    fn ktls_offsets_default_is_refused_by_the_probe() {
        // `valid` at zero is what an unresolved kernel leaves behind, and the
        // probe must read nothing rather than read at offset zero.
        assert_eq!(KtlsIterOffsets::default().valid, 0);
    }

    #[test]
    fn scope_modes_are_distinct_and_all_is_the_zero_value() {
        assert_eq!(DLP_SCOPE_MODE_ALL, 0);
        assert_ne!(DLP_SCOPE_MODE_ALL, DLP_SCOPE_MODE_WORKLOADS);
    }

    #[test]
    fn scope_walks_enough_ancestors_for_a_kubernetes_hierarchy() {
        // kubepods.slice / kubepods-besteffort.slice / kubepods-pod<uid>.slice
        // / cri-containerd-<hash>.scope, plus room for a node whose kubelet
        // sits under another slice of its own.
        const { assert!(DLP_SCOPE_ANCESTOR_LEVELS >= 4) };
    }

    #[test]
    fn ktls_suppress_window_outlives_one_call_frame() {
        // Long enough for SSL_write to reach tls_sw_sendmsg, short enough that
        // a process which stopped going through a probed library is captured.
        assert_eq!(DLP_KTLS_SUPPRESS_WINDOW_NS, 100_000_000);
    }

    #[test]
    fn dlp_socket_is_a_fixed_layout_block() {
        assert_eq!(mem::size_of::<DlpSocket>(), 40);
        assert_eq!(mem::align_of::<DlpSocket>(), 4);
        assert_eq!(mem::offset_of!(DlpSocket, src_addr), 0);
        assert_eq!(mem::offset_of!(DlpSocket, dst_addr), 16);
        assert_eq!(mem::offset_of!(DlpSocket, src_port), 32);
        assert_eq!(mem::offset_of!(DlpSocket, dst_port), 34);
        assert_eq!(mem::offset_of!(DlpSocket, family), 36);
        assert_eq!(mem::offset_of!(DlpSocket, protocol), 37);
        assert_eq!(mem::offset_of!(DlpSocket, source), 38);
    }

    #[test]
    fn a_default_socket_claims_nothing() {
        let s = DlpSocket::default();
        assert_eq!(s.source, DLP_FLOW_SOURCE_NONE);
        assert_eq!(s.family, DLP_FLOW_FAMILY_UNSPEC);
        assert_eq!(s.dst_addr, [0; 4]);
        assert_eq!(s.dst_port, 0);
    }

    #[test]
    fn flow_sources_are_distinct_and_none_is_the_zero_value() {
        assert_eq!(DLP_FLOW_SOURCE_NONE, 0);
        assert_ne!(DLP_FLOW_SOURCE_KERNEL_SOCKET, DLP_FLOW_SOURCE_NONE);
        assert_ne!(DLP_FLOW_SOURCE_CORRELATED, DLP_FLOW_SOURCE_NONE);
        assert_ne!(DLP_FLOW_SOURCE_CORRELATED, DLP_FLOW_SOURCE_KERNEL_SOCKET);
    }

    #[test]
    fn flow_families_match_the_kernel_numbering() {
        assert_eq!(DLP_FLOW_FAMILY_IPV4, 2);
        assert_eq!(DLP_FLOW_FAMILY_IPV6, 10);
        assert_eq!(DLP_FLOW_PROTOCOL_TCP, 6);
    }

    #[test]
    fn task_socket_entry_carries_its_own_age() {
        assert_eq!(mem::size_of::<DlpTaskSocket>(), 56);
        assert_eq!(mem::align_of::<DlpTaskSocket>(), 8);
        assert_eq!(mem::offset_of!(DlpTaskSocket, socket), 0);
        assert_eq!(mem::offset_of!(DlpTaskSocket, at_ns), 40);
        assert_eq!(mem::offset_of!(DlpTaskSocket, connections), 48);
        assert_eq!(DlpTaskSocket::default().at_ns, 0);
        assert_eq!(DlpTaskSocket::default().connections, 0);
    }

    fn joined_socket(dst_port: u16) -> DlpSocket {
        DlpSocket {
            src_addr: [0x0a00_0001, 0, 0, 0],
            dst_addr: [0x0a00_0002, 0, 0, 0],
            src_port: 40000,
            dst_port,
            family: DLP_FLOW_FAMILY_IPV4,
            protocol: DLP_FLOW_PROTOCOL_TCP,
            source: DLP_FLOW_SOURCE_KERNEL_SOCKET,
            _pad: 0,
        }
    }

    fn joined_entry(dst_port: u16, at_ns: u64, connections: u32) -> DlpTaskSocket {
        DlpTaskSocket {
            socket: joined_socket(dst_port),
            at_ns,
            connections,
            _padding: 0,
        }
    }

    #[test]
    fn a_thread_first_seen_holds_one_connection() {
        assert_eq!(dlp_joined_connections(None, &joined_socket(443), 1_000), 1);
    }

    #[test]
    fn a_second_live_connection_on_the_thread_is_counted() {
        let previous = joined_entry(443, 1_000, 1);
        assert_eq!(
            dlp_joined_connections(Some(&previous), &joined_socket(8443), 2_000),
            2
        );
        let previous = joined_entry(8443, 2_000, 2);
        assert_eq!(
            dlp_joined_connections(Some(&previous), &joined_socket(9443), 3_000),
            3
        );
    }

    #[test]
    fn the_same_connection_established_again_is_not_a_second_one() {
        let previous = joined_entry(443, 1_000, 1);
        assert_eq!(
            dlp_joined_connections(Some(&previous), &joined_socket(443), 2_000),
            1
        );
    }

    #[test]
    fn an_aged_or_correlated_entry_starts_the_count_over() {
        let aged = joined_entry(443, 1_000, 5);
        let later = 1_000 + DLP_JOINED_SOCKET_WINDOW_NS;
        assert_eq!(
            dlp_joined_connections(Some(&aged), &joined_socket(8443), later),
            1
        );
        let mut correlated = joined_entry(443, 1_000, 0);
        correlated.socket.source = DLP_FLOW_SOURCE_CORRELATED;
        assert_eq!(
            dlp_joined_connections(Some(&correlated), &joined_socket(8443), 2_000),
            1
        );
    }

    #[test]
    fn the_count_saturates_rather_than_wrapping_to_one() {
        let previous = joined_entry(443, 1_000, u32::MAX);
        assert_eq!(
            dlp_joined_connections(Some(&previous), &joined_socket(8443), 2_000),
            u32::MAX
        );
    }

    #[test]
    fn a_thread_holding_one_connection_is_read_as_that_connection() {
        let socket = dlp_task_socket_at(&joined_entry(443, 1_000, 1), 2_000);
        assert_eq!(socket.source, DLP_FLOW_SOURCE_KERNEL_SOCKET);
        assert_eq!(socket.dst_port, 443);
    }

    #[test]
    fn a_thread_multiplexing_connections_is_only_a_correlation() {
        let socket = dlp_task_socket_at(&joined_entry(8443, 1_000, 2), 2_000);
        assert_eq!(socket.source, DLP_FLOW_SOURCE_CORRELATED);
        assert_eq!(socket.dst_port, 8443);
    }

    #[test]
    fn each_writer_is_aged_on_its_own_window() {
        let joined = joined_entry(443, 1_000, 1);
        let past_frame = 1_000 + DLP_TASK_SOCKET_WINDOW_NS;
        assert_eq!(
            dlp_task_socket_at(&joined, past_frame).source,
            DLP_FLOW_SOURCE_KERNEL_SOCKET
        );
        assert_eq!(
            dlp_task_socket_at(&joined, 1_000 + DLP_JOINED_SOCKET_WINDOW_NS),
            DlpSocket::default()
        );
        let mut correlated = joined;
        correlated.socket.source = DLP_FLOW_SOURCE_CORRELATED;
        correlated.connections = 0;
        assert_eq!(
            dlp_task_socket_at(&correlated, past_frame),
            DlpSocket::default()
        );
        assert_eq!(
            dlp_task_socket_at(&correlated, 500),
            DlpSocket::default(),
            "a stamp from the future is not trusted"
        );
    }

    #[test]
    fn sock_offsets_default_is_refused_by_the_probe() {
        assert_eq!(mem::size_of::<SockOffsets>(), 36);
        assert_eq!(mem::align_of::<SockOffsets>(), 4);
        assert_eq!(mem::offset_of!(SockOffsets, sk_common), 0);
        assert_eq!(mem::offset_of!(SockOffsets, valid), 32);
        assert_eq!(SockOffsets::default().valid, 0);
    }

    #[test]
    fn header_size_is_read_off_the_type() {
        assert_eq!(DLP_EVENT_HEADER_SIZE, 72);
        assert_eq!(
            DLP_EVENT_HEADER_SIZE,
            mem::offset_of!(DlpEventSmall, data_excerpt)
        );
        assert_eq!(
            mem::size_of::<DlpEvent>(),
            DLP_EVENT_HEADER_SIZE + DLP_MAX_EXCERPT
        );
        assert_eq!(
            mem::size_of::<DlpEventSmall>(),
            DLP_EVENT_HEADER_SIZE + DLP_SMALL_EXCERPT
        );
    }

    #[test]
    fn a_record_header_is_the_event_header() {
        assert_eq!(mem::size_of::<DlpRecordHeader>(), DLP_EVENT_HEADER_SIZE);
        assert_eq!(mem::align_of::<DlpRecordHeader>(), 8);
        assert_eq!(mem::offset_of!(DlpRecordHeader, pid), 0);
        assert_eq!(mem::offset_of!(DlpRecordHeader, tgid), 4);
        assert_eq!(mem::offset_of!(DlpRecordHeader, timestamp_ns), 8);
        assert_eq!(mem::offset_of!(DlpRecordHeader, cgroup_id), 16);
        assert_eq!(mem::offset_of!(DlpRecordHeader, data_len), 24);
        assert_eq!(mem::offset_of!(DlpRecordHeader, direction), 28);
        assert_eq!(mem::offset_of!(DlpRecordHeader, flow), 32);
    }

    #[test]
    fn a_whole_record_holds_one_tls_record_and_never_less_than_the_bounded_copy() {
        assert_eq!(DLP_RECORD_MAX, 1 << 14);
        assert_eq!(DLP_RECORD_MIN as usize, DLP_MAX_EXCERPT);
        const { assert!(DLP_RECORD_MIN < DLP_RECORD_MAX) };
    }

    #[test]
    fn a_captured_range_is_plain_old_data_of_three_words() {
        assert_eq!(mem::size_of::<DlpCapturedRange>(), 24);
        assert_eq!(mem::offset_of!(DlpCapturedRange, start), 0);
        assert_eq!(mem::offset_of!(DlpCapturedRange, end), 8);
        assert_eq!(mem::offset_of!(DlpCapturedRange, at_ns), 16);
    }

    #[test]
    fn a_send_of_the_scanned_bytes_is_covered() {
        let range = dlp_captured_range(0x1000, 0x4000, 1_000);
        assert!(dlp_ktls_send_covered(&range, 0x1000, 0x4000, 2_000));
        // OpenSSL cuts a large write into records sent one after the other.
        assert!(dlp_ktls_send_covered(&range, 0x1000, 0x2000, 2_000));
        assert!(dlp_ktls_send_covered(&range, 0x3000, 0x2000, 2_000));
    }

    #[test]
    fn a_send_of_other_bytes_is_not_covered() {
        let range = dlp_captured_range(0x1000, 0x100, 1_000);
        assert!(!dlp_ktls_send_covered(&range, 0x9000, 0x100, 2_000));
        assert!(!dlp_ktls_send_covered(&range, 0x0f00, 0x100, 2_000));
        // More bytes than were scanned, starting where the scan started.
        assert!(!dlp_ktls_send_covered(&range, 0x1000, 0x101, 2_000));
        assert!(!dlp_ktls_send_covered(&range, 0x1100, 1, 2_000));
        assert!(!dlp_ktls_send_covered(&range, 0x1000, 0, 2_000));
    }

    #[test]
    fn a_scan_covers_nothing_past_its_window() {
        let range = dlp_captured_range(0x1000, 0x100, 1_000);
        let late = 1_000 + DLP_KTLS_SUPPRESS_WINDOW_NS;
        assert!(!dlp_ktls_send_covered(&range, 0x1000, 0x100, late));
        assert!(!dlp_ktls_send_covered(&range, 0x1000, 0x100, 500));
        assert!(!dlp_captured_recently(&range, late));
        assert!(dlp_captured_recently(&range, 2_000));
    }

    #[test]
    fn an_empty_or_wrapping_scan_covers_nothing() {
        let empty = dlp_captured_range(0x1000, 0, 1_000);
        assert!(!dlp_ktls_send_covered(&empty, 0x1000, 1, 2_000));
        assert!(!dlp_captured_recently(&empty, 2_000));
        let wrapping = dlp_captured_range(u64::MAX - 1, 4, 1_000);
        assert!(!dlp_ktls_send_covered(&wrapping, u64::MAX - 1, 1, 2_000));
        assert!(!dlp_captured_recently(&wrapping, 2_000));
        assert_eq!(DlpCapturedRange::default().end, 0);
    }

    #[test]
    fn iovec_take_skips_what_the_iterator_consumed_and_caps_at_the_call() {
        // First segment, partly consumed.
        assert_eq!(dlp_iovec_take(100, 40, 1_000), 60);
        // A segment longer than what the call still moves.
        assert_eq!(dlp_iovec_take(100, 0, 30), 30);
        // A consumed or empty segment transfers nothing.
        assert_eq!(dlp_iovec_take(40, 40, 1_000), 0);
        assert_eq!(dlp_iovec_take(0, 0, 1_000), 0);
        assert_eq!(dlp_iovec_take(100, 0, 0), 0);
        assert_eq!(DLP_IOVEC_SIZE, 16);
    }

    #[test]
    fn a_correlation_window_outlives_one_call_frame() {
        assert_eq!(DLP_TASK_SOCKET_WINDOW_NS, DLP_KTLS_SUPPRESS_WINDOW_NS);
        const { assert!(DLP_TASK_SOCKET_MAX_TASKS >= 1024) };
    }

    #[test]
    fn a_joined_socket_lives_as_long_as_the_identity_that_opened_it() {
        assert_eq!(
            DLP_JOINED_SOCKET_WINDOW_NS,
            crate::attribution::ATTRIBUTION_IDENTITY_TTL_NS
        );
        const { assert!(DLP_JOINED_SOCKET_WINDOW_NS > DLP_TASK_SOCKET_WINDOW_NS) };
    }
}
