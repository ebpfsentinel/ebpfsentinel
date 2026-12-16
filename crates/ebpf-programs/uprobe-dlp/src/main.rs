#![no_std]
#![no_main]

use aya_ebpf::bindings::bpf_dynptr;
use aya_ebpf::{
    btf_maps::{Array, HashMap, LruHashMap, PerCpuArray, RingBuf},
    helpers::{
        bpf_get_current_cgroup_id, bpf_get_current_pid_tgid, bpf_ktime_get_boot_ns, generated,
    },
    macros::{btf_map, kprobe, kretprobe, uprobe, uretprobe},
    programs::{ProbeContext, RetProbeContext},
};
use core::ffi::c_void;
use ebpf_common::dlp::{
    DLP_DIRECTION_READ, DLP_DIRECTION_WRITE, DLP_FLOW_FAMILY_IPV4, DLP_FLOW_FAMILY_IPV6,
    DLP_FLOW_PROTOCOL_TCP, DLP_FLOW_SOURCE_CORRELATED, DLP_FLOW_SOURCE_KERNEL_SOCKET,
    DLP_IOVEC_SIZE, DLP_KTLS_IOVEC_SEGMENTS, DLP_MAX_EXCERPT, DLP_METRIC_COUNT, DLP_METRIC_ERRORS,
    DLP_METRIC_EVENTS_DROPPED, DLP_METRIC_KTLS_EVENTS, DLP_METRIC_KTLS_SUPPRESSED,
    DLP_METRIC_KTLS_UNREADABLE, DLP_METRIC_OUT_OF_SCOPE, DLP_METRIC_OVER_BUDGET,
    DLP_METRIC_READ_EVENTS, DLP_METRIC_TOTAL_SEEN, DLP_METRIC_WRITE_EVENTS,
    DLP_PROCESS_BUDGET_MAX_TASKS, DLP_RECORD_MAX, DLP_SCOPE_ANCESTOR_LEVELS, DLP_SCOPE_MAX_CGROUPS,
    DLP_SCOPE_MODE_WORKLOADS, DLP_SMALL_EXCERPT, DLP_TASK_SOCKET_MAX_TASKS, DlpCapturedRange,
    DlpEvent, DlpEventSmall, DlpProcessBudget, DlpRecordHeader, DlpSocket, DlpTaskSocket,
    KtlsIterOffsets, SockOffsets, SslExArgs, SslReadArgs, dlp_budget_admit, dlp_captured_range,
    dlp_captured_recently, dlp_ex_buf_len, dlp_ex_len, dlp_iovec_take, dlp_ktls_send_covered,
    dlp_task_socket_at,
};
use ebpf_helpers::increment_metric;
use ebpf_helpers::kfuncs::BpfDynptr;
use ebpf_helpers::ringbuf::{avail_data, submit_flags};

ebpf_helpers::pidns_view!();

// ── Maps ────────────────────────────────────────────────────────────

/// Kernel->userspace DLP event ring buffer, 4 MiB: about 1,000 full events
/// of 4,176 bytes, or 12,400 small ones of 336, or 250 whole records at the
/// `dlp.record_bytes` ceiling of 16,384 plus their 80 bytes of header. Those are the record sizes
/// the kernel charges, the event plus the ring buffer's own 8-byte header,
/// and they grew with the socket block the event now carries: 10 full events
/// fewer in the same 4 MiB, which is why the reservation is unchanged.
/// Emission is refused only when a reserve fails (sizing in
/// `ebpf_helpers::ringbuf`).
#[btf_map]
static EVENTS: RingBuf<DlpEvent, { 1024 * 4096 }> = RingBuf::new();

/// Per-task context: saves SSL_read entry arguments for the uretprobe.
/// Uses LRU eviction so entries from crashed processes (SIGKILL during
/// SSL_read) are automatically reclaimed when the map is full.
#[btf_map]
static SSL_READ_ARGS: LruHashMap<u64, SslReadArgs, 10240> = LruHashMap::new();

/// `SSL_write_ex` context: the buffer and the address of the byte count,
/// saved at entry for the return probe. The `_ex` call says how much it wrote
/// only once it returns, through that address, so the plaintext is taken then.
#[btf_map]
static SSL_WRITE_EX_ARGS: LruHashMap<u64, SslExArgs, 10240> = LruHashMap::new();

/// `SSL_read_ex` context, as `SSL_WRITE_EX_ARGS` keeps it for the write.
#[btf_map]
static SSL_READ_EX_ARGS: LruHashMap<u64, SslExArgs, 10240> = LruHashMap::new();

/// Go `crypto/tls` read context: the slice saved at `(*Conn).Read` entry for
/// the probes on its return instructions. Keyed by `(tgid, goroutine)` rather
/// than by thread, because a goroutine that blocks inside `Read` is resumed on
/// whichever thread the scheduler picks.
#[btf_map]
static GO_READ_ARGS: LruHashMap<[u64; 2], SslReadArgs, 10240> = LruHashMap::new();

/// Kernel TLS read context: the destination buffer the message iterator pointed
/// at when `tls_sw_recvmsg` was entered, for the kretprobe that reads it once
/// the kernel has decrypted into it.
///
/// This is a map of its own rather than a second user of `SSL_READ_ARGS`:
/// `SSL_read` reaches `tls_sw_recvmsg` inside its own call frame on the same
/// thread, so sharing one map by `pid_tgid` would have the kernel probe
/// overwrite the arguments the uprobe saved for its own return.
#[btf_map]
static KTLS_READ_ARGS: LruHashMap<u64, KtlsIter, 10240> = LruHashMap::new();

/// The user bytes each thread's last probed TLS write scanned, recorded by
/// `ssl_write` and `ssl_write_ex_entry` once their arguments are known valid.
///
/// An OpenSSL build with kernel TLS enabled hands the plaintext to
/// `tls_sw_sendmsg`, so both the uprobe and the kernel probe see the same
/// bytes and the scanner would raise two alerts for one leak. The kernel probe
/// stands down only for bytes inside this range and inside
/// `DLP_KTLS_SUPPRESS_WINDOW_NS`, and consumes them as it does: a library call
/// cannot buy a pass for other bytes sent straight through the socket. Reads
/// need no range, an `SSL_read` frame being open is what says the library
/// probe reports them (`ssl_read_frame_open`).
#[btf_map]
static DLP_UPROBE_ACTIVE: LruHashMap<u64, DlpCapturedRange, 10240> = LruHashMap::new();

/// Byte offsets of the kernel message-iterator fields, resolved from the
/// running kernel's BTF by userspace. The kernel TLS probes read nothing while
/// `valid` is zero.
#[btf_map]
static KTLS_ITER_OFFSETS: Array<KtlsIterOffsets, 1> = Array::new();

/// A run of zero bytes the excerpts are cleared from. Never written: an
/// excerpt shorter than its event is zero past its length, never the bytes a
/// previous event left in the ring buffer.
#[btf_map]
static DLP_ZEROES: Array<[u8; DLP_MAX_EXCERPT], 1> = Array::new();

/// Per-CPU DLP counters, one slot per `DLP_METRIC_*` index.
#[btf_map]
static DLP_METRICS: PerCpuArray<u64, { DLP_METRIC_COUNT as usize }> = PerCpuArray::new();

/// Which cgroups this agent is allowed to read plaintext from, when
/// `DLP_SCOPE` says `DLP_SCOPE_MODE_WORKLOADS`. Written by userspace from the
/// configured scope; the value is a presence marker and carries nothing.
#[btf_map]
static DLP_CGROUP_ALLOW: HashMap<u64, u8, { DLP_SCOPE_MAX_CGROUPS as usize }> = HashMap::new();

/// The scope mode, slot 0. Unset reads as `DLP_SCOPE_MODE_ALL`, which is what
/// a host agent with no cgroup scope configured has always done.
#[btf_map]
static DLP_SCOPE: Array<u32, 1> = Array::new();

/// The most plaintext one event carries when the probe reads the whole record,
/// slot 0. Written by userspace from `dlp.record_bytes` only once this object
/// loaded with `bpf_probe_read_user_dynptr` callable; unset or zero leaves
/// every buffer on the bounded copy of `DLP_MAX_EXCERPT` bytes.
#[btf_map]
static DLP_RECORD_BYTES: Array<u32, 1> = Array::new();

/// Events one process may emit per `DLP_PROCESS_WINDOW_NS`, slot 0. Written by
/// userspace from `dlp.process_events_per_second`; unset or zero is no budget.
#[btf_map]
static DLP_PROCESS_BUDGET: Array<u32, 1> = Array::new();

/// Each process's count in its current budget window, keyed by tgid.
///
/// Shared by every CPU and updated without an atomic: two threads of one
/// process on two CPUs can lose an increment between them, which lets that
/// process a few events past its budget and never holds back one under it.
#[btf_map]
static DLP_PROCESS_BUDGET_STATE: LruHashMap<
    u32,
    DlpProcessBudget,
    { DLP_PROCESS_BUDGET_MAX_TASKS as usize },
> = LruHashMap::new();

/// Byte offsets of the `struct sock` members the kernel TLS probes read,
/// resolved from the running kernel's BTF by userspace. No socket is read
/// while `valid` is zero, so the event then carries no destination.
#[btf_map]
static SOCK_OFFSETS: Array<SockOffsets, 1> = Array::new();

/// The last socket each task was seen writing TLS plaintext through, stamped
/// by the kernel TLS probes.
///
/// A library uprobe has a plaintext buffer and no socket: `SSL_write` is given
/// an `SSL *`, whose internals this program deliberately does not walk. Where
/// the same write reaches the kernel TLS path, the kernel probe sees the
/// `struct sock` and records it here, and the uprobe path reads it back inside
/// `DLP_TASK_SOCKET_WINDOW_NS` and says the tuple is a correlation rather than
/// a reading.
///
/// This map is the slot the socket-attribution hook fills later: a
/// `sockops` or `cgroup/connect` program recording the sockets a task opens
/// writes the same value type here and the event shape does not move.
#[btf_map]
static DLP_TASK_SOCKET: LruHashMap<u64, DlpTaskSocket, { DLP_TASK_SOCKET_MAX_TASKS as usize }> =
    LruHashMap::new();

/// The socket `tls_sw_recvmsg` was entered on, kept for its return probe the
/// way `KTLS_READ_ARGS` keeps the buffer. Read at the return site the socket
/// argument is gone, and correlating through `DLP_TASK_SOCKET` would downgrade
/// a tuple this program did read to one it merely remembered.
#[btf_map]
static KTLS_READ_SOCKET: LruHashMap<u64, DlpSocket, 10240> = LruHashMap::new();

/// The socket a kernel TLS receive read inside the `SSL_read` call that is
/// still open on this thread, kept for that call's return probe.
///
/// Where OpenSSL drives kernel TLS, `SSL_read` reaches `tls_sw_recvmsg`, and
/// the socket the kernel probe reads there is the one this very read comes
/// off: a reading, not the correlation `DLP_TASK_SOCKET` stores for a later
/// write. It lives exactly one call frame: `SSL_read`'s entry clears what an
/// earlier frame left and its return probe takes it, so no later call on the
/// thread is ever handed it.
#[btf_map]
static SSL_READ_SOCKET: LruHashMap<u64, DlpSocket, 10240> = LruHashMap::new();

// ── Probes ──────────────────────────────────────────────────────────

/// Intercept `SSL_write(ssl, buf, num)` at entry.
/// The plaintext buffer is filled before the call, so we capture it here.
#[uprobe]
pub fn ssl_write(ctx: ProbeContext) {
    increment_metric(DLP_METRIC_TOTAL_SEEN);
    match try_ssl_write(&ctx) {
        Ok(()) => {}
        Err(()) => increment_metric(DLP_METRIC_ERRORS),
    }
}

/// Intercept `SSL_read(ssl, buf, num)` at entry.
/// Save the buffer pointer and length; the buffer will be filled by the time
/// the uretprobe fires.
#[uprobe]
pub fn ssl_read_entry(ctx: ProbeContext) {
    increment_metric(DLP_METRIC_TOTAL_SEEN);
    match try_ssl_read_entry(&ctx) {
        Ok(()) => {}
        Err(()) => increment_metric(DLP_METRIC_ERRORS),
    }
}

/// Intercept `SSL_read` return. Read the now-filled buffer using the
/// pointer saved at entry.
#[uretprobe]
pub fn ssl_read_ret(ctx: RetProbeContext) {
    match try_ssl_read_ret(&ctx) {
        Ok(()) => {}
        Err(()) => increment_metric(DLP_METRIC_ERRORS),
    }
}

/// Intercept `SSL_write_ex(ssl, buf, num, written)` at entry and save the
/// buffer with the address of the count, for the return probe.
///
/// OpenSSL 3 applications reach for the `_ex` calls (curl, and every caller
/// writing more than `INT_MAX` at once), and in OpenSSL `SSL_write_ex` does
/// not go through `SSL_write`: a probe on the `int` call alone never sees it.
#[uprobe]
pub fn ssl_write_ex_entry(ctx: ProbeContext) {
    increment_metric(DLP_METRIC_TOTAL_SEEN);
    match try_ssl_ex_entry(&ctx, &SSL_WRITE_EX_ARGS, true) {
        Ok(()) => {}
        Err(()) => increment_metric(DLP_METRIC_ERRORS),
    }
}

/// Intercept `SSL_write_ex` return: on success, take the bytes it says it
/// wrote out of the buffer saved at entry.
#[uretprobe]
pub fn ssl_write_ex_ret(ctx: RetProbeContext) {
    match try_ssl_write_ex_ret(&ctx) {
        Ok(()) => {}
        Err(()) => increment_metric(DLP_METRIC_ERRORS),
    }
}

/// Intercept `SSL_read_ex(ssl, buf, num, readbytes)` at entry and save the
/// buffer with the address of the count, for the return probe.
#[uprobe]
pub fn ssl_read_ex_entry(ctx: ProbeContext) {
    increment_metric(DLP_METRIC_TOTAL_SEEN);
    // Whatever an earlier frame left belongs to another read.
    let _ = SSL_READ_SOCKET.remove(&bpf_get_current_pid_tgid());
    match try_ssl_ex_entry(&ctx, &SSL_READ_EX_ARGS, false) {
        Ok(()) => {}
        Err(()) => increment_metric(DLP_METRIC_ERRORS),
    }
}

/// Intercept `SSL_read_ex` return: on success, read the bytes it says it
/// filled out of the buffer saved at entry.
#[uretprobe]
pub fn ssl_read_ex_ret(ctx: RetProbeContext) {
    match try_ssl_read_ex_ret(&ctx) {
        Ok(()) => {}
        Err(()) => increment_metric(DLP_METRIC_ERRORS),
    }
}

/// Intercept Go `crypto/tls.(*Conn).Write(b []byte)` at entry. The register
/// ABI passes the receiver and the slice header in the first three integer
/// registers, so the plaintext pointer and its length are read from there.
#[uprobe]
pub fn go_tls_write(ctx: ProbeContext) {
    increment_metric(DLP_METRIC_TOTAL_SEEN);
    match try_go_tls_write(&ctx) {
        Ok(()) => {}
        Err(()) => increment_metric(DLP_METRIC_ERRORS),
    }
}

/// Intercept Go `crypto/tls.(*Conn).Read(b []byte)` at entry and save the
/// slice for the return-site probes.
#[uprobe]
pub fn go_tls_read_entry(ctx: ProbeContext) {
    increment_metric(DLP_METRIC_TOTAL_SEEN);
    match try_go_tls_read_entry(&ctx) {
        Ok(()) => {}
        Err(()) => increment_metric(DLP_METRIC_ERRORS),
    }
}

/// Fires on each return instruction of Go `(*Conn).Read`. A uretprobe cannot
/// be used on Go: it rewrites the return address on a stack the runtime is
/// free to move, which crashes the process on the next stack growth. This is
/// a plain uprobe placed on every `RET` the function holds, where the first
/// result register carries the byte count.
#[uprobe]
pub fn go_tls_read_ret(ctx: ProbeContext) {
    match try_go_tls_read_ret(&ctx) {
        Ok(()) => {}
        Err(()) => increment_metric(DLP_METRIC_ERRORS),
    }
}

// ── Implementation ──────────────────────────────────────────────────

/// Intercept `tls_sw_sendmsg(sk, msg, size)` at entry.
///
/// This is the kernel TLS send path: the socket does the record framing and
/// the encryption, so no userspace library holds the plaintext and no uprobe
/// can see it. The message iterator still points at the caller's plaintext at
/// entry, which is what makes one probe here cover every process on the host
/// at once, whatever language or TLS library it was written against.
///
/// Hardware crypto offload (`TLS_HW`) is a different path and is not covered:
/// the plaintext goes to the card, not through `tls_sw_sendmsg`.
#[kprobe]
pub fn ktls_sendmsg(ctx: ProbeContext) {
    increment_metric(DLP_METRIC_TOTAL_SEEN);
    match try_ktls_sendmsg(&ctx) {
        Ok(()) => {}
        Err(()) => increment_metric(DLP_METRIC_ERRORS),
    }
}

/// Intercept `tls_sw_recvmsg(sk, msg, len, flags, addr_len)` at entry and save
/// the destination buffer. At entry it is still empty, so nothing is read here.
#[kprobe]
pub fn ktls_recvmsg_entry(ctx: ProbeContext) {
    increment_metric(DLP_METRIC_TOTAL_SEEN);
    match try_ktls_recvmsg_entry(&ctx) {
        Ok(()) => {}
        Err(()) => increment_metric(DLP_METRIC_ERRORS),
    }
}

/// Intercept `tls_sw_recvmsg` return and read the decrypted plaintext out of
/// the buffer saved at entry, clamped to the byte count the kernel returned.
#[kretprobe]
pub fn ktls_recvmsg_ret(ctx: RetProbeContext) {
    match try_ktls_recvmsg_ret(&ctx) {
        Ok(()) => {}
        Err(()) => increment_metric(DLP_METRIC_ERRORS),
    }
}

#[inline(always)]
fn try_ssl_write(ctx: &ProbeContext) -> Result<(), ()> {
    // SSL_write(SSL *ssl, const void *buf, int num)
    //   arg(0) = ssl, arg(1) = buf, arg(2) = num
    // A library whose `SSL_write_ex` is a wrapper over `SSL_write` (BoringSSL)
    // reaches here inside the `_ex` frame. This probe takes the bytes, so the
    // frame's return probe must find nothing to take a second time.
    let _ = SSL_WRITE_EX_ARGS.remove(&bpf_get_current_pid_tgid());
    let buf: *const u8 = ctx.arg(1).ok_or(())?;
    let num: i32 = ctx.arg(2).ok_or(())?;

    if num <= 0 || buf.is_null() {
        return Ok(());
    }

    // Recorded only once the call is known to carry bytes, and only for those
    // bytes: an empty or null write scans nothing and covers nothing.
    record_captured_range(buf as u64, num as u64);
    emit_dlp_event(buf, num as u32, DLP_DIRECTION_WRITE, task_socket());
    increment_metric(DLP_METRIC_WRITE_EVENTS);
    Ok(())
}

#[inline(always)]
fn try_ssl_read_entry(ctx: &ProbeContext) -> Result<(), ()> {
    // SSL_read(SSL *ssl, void *buf, int num)
    //   arg(0) = ssl, arg(1) = buf, arg(2) = num
    let pid_tgid = bpf_get_current_pid_tgid();
    // Whatever an earlier frame left belongs to another read.
    let _ = SSL_READ_SOCKET.remove(&pid_tgid);
    // Inside an `SSL_read_ex` wrapping this call, this frame reports the
    // bytes and the outer return probe must find nothing to report again.
    let _ = SSL_READ_EX_ARGS.remove(&pid_tgid);
    let buf: *const u8 = ctx.arg(1).ok_or(())?;
    let num: i32 = ctx.arg(2).ok_or(())?;

    if num <= 0 || buf.is_null() {
        return Ok(());
    }

    let args = SslReadArgs {
        buf_ptr: buf as u64,
        buf_len: num as u32,
        _padding: 0,
    };

    // Save args for the uretprobe; ignore insert errors.
    let _ = SSL_READ_ARGS.insert(&pid_tgid, &args, 0);
    Ok(())
}

#[inline(always)]
fn try_ssl_read_ret(ctx: &RetProbeContext) -> Result<(), ()> {
    let pid_tgid = bpf_get_current_pid_tgid();

    // Lookup saved entry args. If missing, nothing to do.
    let args_ptr = SSL_READ_ARGS.get_ptr(&pid_tgid).ok_or(())?;
    let args = unsafe { *args_ptr };

    // Always clean up the map entries.
    let _ = SSL_READ_ARGS.remove(&pid_tgid);
    let read_socket = SSL_READ_SOCKET
        .get_ptr(&pid_tgid)
        .map(|ptr| unsafe { *ptr });
    let _ = SSL_READ_SOCKET.remove(&pid_tgid);

    // SSL_read returns the number of bytes read, or ≤0 on error/EOF.
    let ret: i32 = ctx.ret();
    if ret <= 0 {
        return Ok(());
    }

    // Clamp to what the buffer can actually hold.
    let actual_len = if (ret as u32) < args.buf_len {
        ret as u32
    } else {
        args.buf_len
    };

    // The socket the kernel read under this call names the read itself; only
    // a library doing its own record layer falls back to the correlation.
    let socket = read_socket.unwrap_or_else(task_socket);
    emit_dlp_event(
        args.buf_ptr as *const u8,
        actual_len,
        DLP_DIRECTION_READ,
        socket,
    );
    increment_metric(DLP_METRIC_READ_EVENTS);
    Ok(())
}

/// Save an `_ex` call's buffer and count address into `args`, keyed by thread.
///
/// The arguments are `(ssl, buf, num, count)`, `num` and `*count` being
/// `size_t`. What an earlier frame on this thread left is dropped first, so a
/// return probe can only ever pair with the entry of its own call. A write
/// (`records_send`) records the range its return probe will scan, so the
/// kernel TLS send made inside the call stands down for those bytes alone.
#[inline(always)]
fn try_ssl_ex_entry(
    ctx: &ProbeContext,
    args: &LruHashMap<u64, SslExArgs, 10240>,
    records_send: bool,
) -> Result<(), ()> {
    let pid_tgid = bpf_get_current_pid_tgid();
    let _ = args.remove(&pid_tgid);
    let buf: u64 = ctx.arg(1).ok_or(())?;
    let num: u64 = ctx.arg(2).ok_or(())?;
    let count: u64 = ctx.arg(3).ok_or(())?;
    if buf == 0 || num == 0 || count == 0 {
        return Ok(());
    }
    let saved = SslExArgs {
        buf_ptr: buf,
        count_ptr: count,
        buf_len: dlp_ex_buf_len(num),
        _padding: 0,
    };
    let _ = args.insert(&pid_tgid, &saved, 0);
    if records_send {
        record_captured_range(buf, u64::from(saved.buf_len));
    }
    Ok(())
}

/// Take the saved `_ex` frame of this thread out of `args` and the length it
/// moved, or `None` when there is nothing to report: no frame (a wrapped
/// `int` call already reported it), a failed call, or no byte moved.
#[inline(always)]
fn take_ssl_ex(
    ctx: &RetProbeContext,
    args: &LruHashMap<u64, SslExArgs, 10240>,
) -> Result<Option<(u64, u32)>, ()> {
    let pid_tgid = bpf_get_current_pid_tgid();
    let Some(saved_ptr) = args.get_ptr(&pid_tgid) else {
        return Ok(None);
    };
    // SAFETY: the pointer came from a lookup on this map and the value is
    // copied out before the entry is removed.
    let saved = unsafe { *saved_ptr };
    let _ = args.remove(&pid_tgid);

    let ret: i32 = ctx.ret();
    if ret != 1 {
        return Ok(None);
    }
    let mut count: u64 = 0;
    // SAFETY: `count` is a live stack `u64` of the size read; the source is
    // the caller's `size_t *`, read with the fault-tolerant user helper.
    let rc = unsafe {
        generated::bpf_probe_read_user(
            (&raw mut count).cast::<c_void>(),
            core::mem::size_of::<u64>() as u32,
            saved.count_ptr as *const c_void,
        )
    };
    if rc != 0 {
        return Err(());
    }
    let len = dlp_ex_len(ret, count, saved.buf_len);
    if len == 0 {
        return Ok(None);
    }
    Ok(Some((saved.buf_ptr, len)))
}

#[inline(always)]
fn try_ssl_write_ex_ret(ctx: &RetProbeContext) -> Result<(), ()> {
    let Some((buf, len)) = take_ssl_ex(ctx, &SSL_WRITE_EX_ARGS)? else {
        return Ok(());
    };
    emit_dlp_event(buf as *const u8, len, DLP_DIRECTION_WRITE, task_socket());
    increment_metric(DLP_METRIC_WRITE_EVENTS);
    Ok(())
}

#[inline(always)]
fn try_ssl_read_ex_ret(ctx: &RetProbeContext) -> Result<(), ()> {
    let pid_tgid = bpf_get_current_pid_tgid();
    let read_socket = SSL_READ_SOCKET
        .get_ptr(&pid_tgid)
        // SAFETY: the pointer came from a lookup on this map and the value
        // is copied out before the entry is removed.
        .map(|ptr| unsafe { *ptr });
    let _ = SSL_READ_SOCKET.remove(&pid_tgid);
    let Some((buf, len)) = take_ssl_ex(ctx, &SSL_READ_EX_ARGS)? else {
        return Ok(());
    };
    // As for `SSL_read`: the socket a kernel TLS receive read under this call
    // names the read itself.
    let socket = read_socket.unwrap_or_else(task_socket);
    emit_dlp_event(buf as *const u8, len, DLP_DIRECTION_READ, socket);
    increment_metric(DLP_METRIC_READ_EVENTS);
    Ok(())
}

/// The registers Go's internal register ABI uses for a method taking one
/// slice: the receiver, the slice data pointer and its length, plus the
/// register the runtime pins the current goroutine in. The first integer
/// register also carries the first result at a return instruction.
struct GoRegs {
    arg0: u64,
    arg1: u64,
    arg2: u64,
    goroutine: u64,
}

/// amd64: arguments in RAX, RBX, RCX; the goroutine in R14.
#[cfg(bpf_target_arch = "x86_64")]
#[inline(always)]
fn go_regs(ctx: &ProbeContext) -> Option<GoRegs> {
    let regs = unsafe { &*ctx.regs };
    Some(GoRegs {
        arg0: regs.rax,
        arg1: regs.rbx,
        arg2: regs.rcx,
        goroutine: regs.r14,
    })
}

/// arm64: arguments in X0, X1, X2; the goroutine in X28.
#[cfg(bpf_target_arch = "aarch64")]
#[inline(always)]
fn go_regs(ctx: &ProbeContext) -> Option<GoRegs> {
    let regs = unsafe { &*ctx.regs };
    Some(GoRegs {
        arg0: regs.regs[0],
        arg1: regs.regs[1],
        arg2: regs.regs[2],
        goroutine: regs.regs[28],
    })
}

/// Go's register ABI is defined for amd64 and arm64 only among the targets
/// this agent ships; anywhere else the Go probes read nothing.
#[cfg(not(any(bpf_target_arch = "x86_64", bpf_target_arch = "aarch64")))]
#[inline(always)]
fn go_regs(_ctx: &ProbeContext) -> Option<GoRegs> {
    None
}

#[inline(always)]
fn go_read_key(goroutine: u64) -> [u64; 2] {
    [bpf_get_current_pid_tgid() >> 32, goroutine]
}

#[inline(always)]
fn try_go_tls_write(ctx: &ProbeContext) -> Result<(), ()> {
    let regs = go_regs(ctx).ok_or(())?;
    let (buf, len) = (regs.arg1, regs.arg2);
    if buf == 0 || len == 0 || len > i32::MAX as u64 {
        return Ok(());
    }
    emit_dlp_event(
        buf as *const u8,
        len as u32,
        DLP_DIRECTION_WRITE,
        task_socket(),
    );
    increment_metric(DLP_METRIC_WRITE_EVENTS);
    Ok(())
}

#[inline(always)]
fn try_go_tls_read_entry(ctx: &ProbeContext) -> Result<(), ()> {
    let regs = go_regs(ctx).ok_or(())?;
    let (buf, len) = (regs.arg1, regs.arg2);
    if buf == 0 || len == 0 || len > i32::MAX as u64 || regs.goroutine == 0 {
        return Ok(());
    }
    let args = SslReadArgs {
        buf_ptr: buf,
        buf_len: len as u32,
        _padding: 0,
    };
    let _ = GO_READ_ARGS.insert(&go_read_key(regs.goroutine), &args, 0);
    Ok(())
}

#[inline(always)]
fn try_go_tls_read_ret(ctx: &ProbeContext) -> Result<(), ()> {
    let regs = go_regs(ctx).ok_or(())?;
    let key = go_read_key(regs.goroutine);
    let args_ptr = GO_READ_ARGS.get_ptr(&key).ok_or(())?;
    let args = unsafe { *args_ptr };
    let _ = GO_READ_ARGS.remove(&key);

    // `n int` is the first result; an error return carries n == 0.
    let ret = regs.arg0 as i64;
    if ret <= 0 {
        return Ok(());
    }
    let actual_len = if (ret as u64) < u64::from(args.buf_len) {
        ret as u32
    } else {
        args.buf_len
    };
    emit_dlp_event(
        args.buf_ptr as *const u8,
        actual_len,
        DLP_DIRECTION_READ,
        task_socket(),
    );
    increment_metric(DLP_METRIC_READ_EVENTS);
    Ok(())
}

// ── Helpers ─────────────────────────────────────────────────────────

/// A plaintext run the kernel TLS probes found behind a message iterator:
/// a user-space address and the number of bytes readable from it.
struct KtlsBuf {
    base: u64,
    len: u64,
}

/// What a kernel TLS message iterator holds of user memory: one flat buffer,
/// or an array of `struct iovec` starting at the segment the iterator sits on.
/// Stored as it is between the entry and the return of a receive, because the
/// kernel decrypts into the user pages only once the call has run.
#[repr(C)]
#[derive(Clone, Copy)]
struct KtlsIter {
    /// The flat buffer, or the address of the current `struct iovec`.
    base: u64,
    /// Bytes of the first run (the buffer or the current segment) the
    /// iterator already consumed.
    skip: u64,
    /// Bytes the call moves at most.
    count: u64,
    /// 1 when `base` is an iovec array, 0 when it is the buffer itself.
    vectored: u8,
    _pad: [u8; 7],
}

/// Record the user bytes a library uprobe scanned, or is about to scan at
/// its return, on this thread.
#[inline(always)]
fn record_captured_range(buf: u64, len: u64) {
    let pid_tgid = bpf_get_current_pid_tgid();
    let now = unsafe { bpf_ktime_get_boot_ns() };
    let range = dlp_captured_range(buf, len, now);
    let _ = DLP_UPROBE_ACTIVE.insert(&pid_tgid, &range, 0);
}

/// Whether a kernel TLS send of `buf` is plaintext a library uprobe on this
/// thread already scanned. A covered send consumes its bytes from the range,
/// so a second send of the same addresses, rewritten in between, is scanned.
#[inline(always)]
fn ktls_send_covered(buf: &KtlsBuf) -> bool {
    let pid_tgid = bpf_get_current_pid_tgid();
    let Some(range_ptr) = DLP_UPROBE_ACTIVE.get_ptr_mut(&pid_tgid) else {
        return false;
    };
    let now = unsafe { bpf_ktime_get_boot_ns() };
    // SAFETY: the pointer comes from a successful lookup on this map; the
    // entry is keyed by the running thread, which is the only writer.
    let range = unsafe { &mut *range_ptr };
    if !dlp_ktls_send_covered(range, buf.base, buf.len, now) {
        return false;
    }
    // Inside the range, so `base + len <= end` and the sum cannot wrap.
    range.start = buf.base + buf.len;
    true
}

/// Whether a library uprobe on this thread scanned anything recently: decides
/// only which counter an unreadable kernel TLS send is reported under.
#[inline(always)]
fn ktls_send_recently_captured() -> bool {
    let pid_tgid = bpf_get_current_pid_tgid();
    match DLP_UPROBE_ACTIVE.get_ptr(&pid_tgid) {
        Some(range_ptr) => {
            // SAFETY: the pointer comes from a successful lookup on this map
            // and the value is plain old data copied out at once.
            let range = unsafe { *range_ptr };
            let now = unsafe { bpf_ktime_get_boot_ns() };
            dlp_captured_recently(&range, now)
        }
        None => false,
    }
}

/// Whether an `SSL_read` or `SSL_read_ex` call carrying a buffer is open on
/// this thread, so the bytes a kernel TLS receive returns are the ones its
/// return probe reports. The frame is the call itself: opened at entry, taken
/// at return, never stretched by a clock.
#[inline(always)]
fn ssl_read_frame_open() -> bool {
    let pid_tgid = bpf_get_current_pid_tgid();
    SSL_READ_ARGS.get_ptr(&pid_tgid).is_some() || SSL_READ_EX_ARGS.get_ptr(&pid_tgid).is_some()
}

/// Whether the running task's plaintext may leave the kernel.
///
/// A uprobe is a property of an inode, not of a workload: one `libssl.so.3`
/// layer shared by thirty containers arms one probe that fires for all thirty.
/// On a node agent that is somebody else's data, so the scope test sits here,
/// before any excerpt is copied - an event filtered in userspace has already
/// crossed into the agent's address space, its ring buffer and its logs.
///
/// The task's own cgroup is tested first, then its ancestors, so a scope naming
/// a pod slice covers every container the kubelet puts under it without the
/// operator enumerating container ids that change on every restart. The helper
/// answers zero above the root, which ends the walk.
#[inline(always)]
fn in_scope() -> bool {
    let mode = match DLP_SCOPE.get(0) {
        Some(m) => *m,
        None => return true,
    };
    if mode != DLP_SCOPE_MODE_WORKLOADS {
        return true;
    }

    let own = unsafe { bpf_get_current_cgroup_id() };
    if own != 0 && DLP_CGROUP_ALLOW.get_ptr(&own).is_some() {
        return true;
    }

    let mut level = 0u32;
    while level < DLP_SCOPE_ANCESTOR_LEVELS {
        let ancestor = unsafe { generated::bpf_get_current_ancestor_cgroup_id(level as i32) };
        if ancestor == 0 {
            break;
        }
        if DLP_CGROUP_ALLOW.get_ptr(&ancestor).is_some() {
            return true;
        }
        level += 1;
    }

    false
}

#[inline(always)]
fn read_kernel_u64(addr: u64) -> Result<u64, ()> {
    let mut value: u64 = 0;
    let rc = unsafe {
        generated::bpf_probe_read_kernel(
            &raw mut value as *mut c_void,
            core::mem::size_of::<u64>() as u32,
            addr as *const c_void,
        )
    };
    if rc == 0 { Ok(value) } else { Err(()) }
}

#[inline(always)]
fn read_kernel_u32(addr: u64) -> Result<u32, ()> {
    let mut value: u32 = 0;
    let rc = unsafe {
        generated::bpf_probe_read_kernel(
            &raw mut value as *mut c_void,
            core::mem::size_of::<u32>() as u32,
            addr as *const c_void,
        )
    };
    if rc == 0 { Ok(value) } else { Err(()) }
}

#[inline(always)]
fn read_kernel_u16(addr: u64) -> Result<u16, ()> {
    let mut value: u16 = 0;
    let rc = unsafe {
        generated::bpf_probe_read_kernel(
            &raw mut value as *mut c_void,
            core::mem::size_of::<u16>() as u32,
            addr as *const c_void,
        )
    };
    if rc == 0 { Ok(value) } else { Err(()) }
}

#[inline(always)]
fn read_kernel_u8(addr: u64) -> Result<u8, ()> {
    let mut value: u8 = 0;
    let rc = unsafe {
        generated::bpf_probe_read_kernel(
            &raw mut value as *mut c_void,
            core::mem::size_of::<u8>() as u32,
            addr as *const c_void,
        )
    };
    if rc == 0 { Ok(value) } else { Err(()) }
}

/// Read the five-tuple of the socket a kernel TLS call was made on.
///
/// `Err(())` is "nothing readable here": the offsets were never pushed, the
/// pointer is not a socket this program understands, or a read failed. The
/// caller then emits an event with no flow at all rather than one carrying
/// zeroes that read like an address.
///
/// Addresses are converted to the convention the rest of the datapath uses -
/// the host-order value of the big-endian address, one word for IPv4 and four
/// for IPv6 - so an alert's destination is encoded the same way whether it
/// came from a packet or from a socket. The protocol is a constant: kernel TLS
/// exists on TCP alone, and reading `sk_protocol` means reading a bitfield
/// whose position moves between releases for a value that cannot vary.
#[inline(always)]
fn read_sock(sk: u64) -> Result<DlpSocket, ()> {
    if sk == 0 {
        return Err(());
    }
    let offsets = match SOCK_OFFSETS.get(0) {
        Some(o) if o.valid != 0 => o,
        _ => return Err(()),
    };

    let common = sk + u64::from(offsets.sk_common);
    let family = read_kernel_u16(common + u64::from(offsets.skc_family))?;
    let src_port = read_kernel_u16(common + u64::from(offsets.skc_num))?;
    let dst_port_be = read_kernel_u16(common + u64::from(offsets.skc_dport))?;

    let mut socket = DlpSocket {
        src_port,
        dst_port: u16::from_be_bytes(dst_port_be.to_ne_bytes()),
        protocol: DLP_FLOW_PROTOCOL_TCP,
        source: DLP_FLOW_SOURCE_KERNEL_SOCKET,
        ..Default::default()
    };

    if family == u16::from(DLP_FLOW_FAMILY_IPV4) {
        let saddr = read_kernel_u32(common + u64::from(offsets.skc_rcv_saddr))?;
        let daddr = read_kernel_u32(common + u64::from(offsets.skc_daddr))?;
        socket.src_addr[0] = u32::from_be_bytes(saddr.to_ne_bytes());
        socket.dst_addr[0] = u32::from_be_bytes(daddr.to_ne_bytes());
        socket.family = DLP_FLOW_FAMILY_IPV4;
        return Ok(socket);
    }

    if family == u16::from(DLP_FLOW_FAMILY_IPV6) {
        let src_base = common + u64::from(offsets.skc_v6_rcv_saddr);
        let dst_base = common + u64::from(offsets.skc_v6_daddr);
        let mut word = 0u64;
        while word < 4 {
            let s = read_kernel_u32(src_base + word * 4)?;
            let d = read_kernel_u32(dst_base + word * 4)?;
            socket.src_addr[word as usize] = u32::from_be_bytes(s.to_ne_bytes());
            socket.dst_addr[word as usize] = u32::from_be_bytes(d.to_ne_bytes());
            word += 1;
        }
        socket.family = DLP_FLOW_FAMILY_IPV6;
        return Ok(socket);
    }

    Err(())
}

/// Remember the socket this task is writing TLS plaintext through, so a
/// library uprobe firing for the same bytes can name the destination.
///
/// The tuple is stamped `DLP_FLOW_SOURCE_CORRELATED` as it is written, not as
/// it is read: what is stored here is only ever read by somebody else's write,
/// and the stamp is what tells that reader which of the two writers it has.
/// The socket-attribution hook writes the same map with its own stamp.
#[inline(always)]
fn record_task_socket(socket: &DlpSocket) {
    let mut socket = *socket;
    socket.source = DLP_FLOW_SOURCE_CORRELATED;
    let entry = DlpTaskSocket {
        socket,
        at_ns: unsafe { bpf_ktime_get_boot_ns() },
        connections: 0,
        _padding: 0,
    };
    let pid_tgid = current_pid_tgid();
    if pid_tgid != 0 {
        let _ = DLP_TASK_SOCKET.insert(&pid_tgid, &entry, 0);
    }
}

/// The socket this task was last seen on, if it is recent enough to be about
/// this transfer.
///
/// Two writers fill the map and the entry says which one it came from. A
/// kernel TLS probe records the socket it was called on, which is the
/// destination of the *previous* write by the same thread: a thread
/// alternating two connections inside the window would be given the other
/// one, so it comes back `DLP_FLOW_SOURCE_CORRELATED` and the alert claims no
/// more than that. The socket-attribution hook records the last socket the
/// kernel established for this thread, read off the socket itself, and comes
/// back `DLP_FLOW_SOURCE_KERNEL_SOCKET` only while the thread is known to hold
/// that one connection: an event loop or a pool writes on any of several, and
/// the last one opened is then only a correlation. `dlp_task_socket_at` holds
/// both rules and each writer's window.
#[inline(always)]
fn task_socket() -> DlpSocket {
    let pid_tgid = current_pid_tgid();
    if pid_tgid == 0 {
        return DlpSocket::default();
    }
    let Some(entry_ptr) = DLP_TASK_SOCKET.get_ptr(&pid_tgid) else {
        return DlpSocket::default();
    };
    // SAFETY: the pointer comes from a successful map lookup and the value is
    // plain old data copied out at once.
    let entry = unsafe { *entry_ptr };
    let now = unsafe { bpf_ktime_get_boot_ns() };
    dlp_task_socket_at(&entry, now)
}

/// Resolve the user memory a `struct msghdr`'s iterator points at.
///
/// `Ok(None)` is an iterator this probe deliberately does not read: a kernel
/// vector or a page/folio queue, which is what `sendfile` and `splice` produce
/// and which carries no user buffer to excerpt. Those are counted as
/// unreadable rather than treated as an error, because nothing went wrong.
///
/// Every field is addressed through the offsets userspace resolved from the
/// running kernel's BTF. `__ubuf_iovec` and `__iov` share one union slot, so
/// `iov_union` is read once and interpreted by the iterator kind: the flat user
/// buffer itself for `ITER_UBUF`, or a pointer to the current `struct iovec`
/// for `ITER_IOVEC`, the segments after it following at the ABI stride.
/// `iov_offset` is how much of the first run the kernel has already consumed.
#[inline(always)]
fn ktls_iter(msg: u64) -> Result<Option<KtlsIter>, ()> {
    let offsets = match KTLS_ITER_OFFSETS.get(0) {
        Some(o) if o.valid != 0 => o,
        _ => return Err(()),
    };

    let iter = msg + u64::from(offsets.msg_iter);
    let iter_type = read_kernel_u8(iter + u64::from(offsets.iter_type))?;
    let iov_offset = read_kernel_u64(iter + u64::from(offsets.iov_offset))?;
    let union_slot = read_kernel_u64(iter + u64::from(offsets.iov_union))?;
    let count = read_kernel_u64(iter + u64::from(offsets.count))?;

    // `count` is what is left to transfer; for `ITER_UBUF` it is the same
    // field as `__ubuf_iovec.iov_len`, so it needs no further subtraction.
    let vectored = if iter_type == offsets.iter_ubuf {
        0
    } else if iter_type == offsets.iter_iovec {
        1
    } else {
        return Ok(None);
    };
    if union_slot == 0 || count == 0 || count > i32::MAX as u64 {
        return Ok(None);
    }
    Ok(Some(KtlsIter {
        base: union_slot,
        skip: iov_offset,
        count,
        vectored,
        _pad: [0; 7],
    }))
}

/// The `index`-th user run of an iterator, at most `remaining` bytes long.
/// A flat buffer has one run; an iovec array has one per segment, the first
/// entered `skip` bytes in. `None` once the iterator has no run at `index`;
/// a run of zero length is a segment with nothing to move, and the walk goes
/// on past it.
#[inline(always)]
fn ktls_run(iter: &KtlsIter, index: u64, remaining: u64) -> Result<Option<KtlsBuf>, ()> {
    let skip = if index == 0 { iter.skip } else { 0 };
    if iter.vectored == 0 {
        if index != 0 {
            return Ok(None);
        }
        return Ok(Some(KtlsBuf {
            base: iter.base + skip,
            len: remaining,
        }));
    }
    let offsets = match KTLS_ITER_OFFSETS.get(0) {
        Some(o) if o.valid != 0 => o,
        _ => return Err(()),
    };
    let segment = iter.base + index * DLP_IOVEC_SIZE;
    let seg_base = read_kernel_u64(segment + u64::from(offsets.iovec_base))?;
    let seg_len = read_kernel_u64(segment + u64::from(offsets.iovec_len))?;
    let len = dlp_iovec_take(seg_len, skip, remaining);
    if seg_base == 0 {
        return Ok(Some(KtlsBuf { base: 0, len }));
    }
    Ok(Some(KtlsBuf {
        base: seg_base + skip,
        len,
    }))
}

/// Excerpt the user runs of a kernel TLS call that moved `moved` bytes.
///
/// A call over one run (a flat buffer, or a single `struct iovec`, which is
/// how a TLS library hands its record to the kernel) is one event like any
/// other, and a send stands down for the bytes a library uprobe on this
/// thread already scanned. A call over several runs (`writev`, `readv`,
/// `sendmsg` with a vector) is one whole record of its runs laid end to end,
/// so a secret split across two segments is still one run of text for the
/// scanner.
#[inline(always)]
fn ktls_emit(iter: &KtlsIter, moved: u64, direction: u8, socket: DlpSocket) {
    let first = match ktls_run(iter, 0, moved) {
        Ok(Some(buf)) if buf.base != 0 => buf,
        _ => {
            increment_metric(DLP_METRIC_KTLS_UNREADABLE);
            return;
        }
    };
    if first.len >= moved {
        if first.len == 0 || first.len > i32::MAX as u64 {
            return;
        }
        if direction == DLP_DIRECTION_WRITE && ktls_send_covered(&first) {
            increment_metric(DLP_METRIC_KTLS_SUPPRESSED);
            return;
        }
        emit_dlp_event(first.base as *const u8, first.len as u32, direction, socket);
    } else {
        if !in_scope() {
            increment_metric(DLP_METRIC_OUT_OF_SCOPE);
            return;
        }
        if !within_process_budget() {
            increment_metric(DLP_METRIC_OVER_BUDGET);
            return;
        }
        if !emit_ktls_runs(iter, moved, direction, socket) {
            return;
        }
    }
    if direction == DLP_DIRECTION_WRITE {
        increment_metric(DLP_METRIC_WRITE_EVENTS);
    } else {
        increment_metric(DLP_METRIC_READ_EVENTS);
    }
    increment_metric(DLP_METRIC_KTLS_EVENTS);
}

/// One whole-record event holding the runs of a vectored kernel TLS call end
/// to end, up to `DLP_KTLS_IOVEC_SEGMENTS` runs and the record cap (the
/// configured whole-record size, or the bounded excerpt when that is off).
///
/// The reader takes the record's length as the excerpt's, so the reservation
/// is exactly the bytes written: a first pass sums the runs, the second reads
/// them. A run that cannot be read discards the event (counted as an error)
/// rather than sending a hole; bytes in runs past the bound are counted as
/// unreadable. Returns whether an event was sent.
///
/// The dynptr is created and consumed in this one frame, as in
/// `emit_dlp_record`, and the kernel checks every read against its size.
#[inline(never)]
fn emit_ktls_runs(iter: &KtlsIter, moved: u64, direction: u8, flow: DlpSocket) -> bool {
    let limit = match DLP_RECORD_BYTES.get(0) {
        Some(l) => u64::from(*l),
        None => 0,
    };
    let cap = if limit > DLP_MAX_EXCERPT as u64 {
        if limit > u64::from(DLP_RECORD_MAX) {
            u64::from(DLP_RECORD_MAX)
        } else {
            limit
        }
    } else {
        DLP_MAX_EXCERPT as u64
    };

    let mut walked: u64 = 0;
    let mut index: u64 = 0;
    while index < DLP_KTLS_IOVEC_SEGMENTS && walked < moved {
        match ktls_run(iter, index, moved - walked) {
            Ok(Some(run)) => walked += run.len,
            Ok(None) | Err(()) => break,
        }
        index += 1;
    }
    if walked < moved {
        increment_metric(DLP_METRIC_KTLS_UNREADABLE);
    }
    let len = if walked < cap { walked } else { cap } as u32;
    if len == 0 {
        return false;
    }

    let header_len = size_of::<DlpRecordHeader>() as u32;
    let pid_tgid = current_pid_tgid();
    let mut header = DlpRecordHeader {
        pid: pid_tgid as u32,
        tgid: (pid_tgid >> 32) as u32,
        // SAFETY: helper with no argument, callable from any probe.
        timestamp_ns: unsafe { bpf_ktime_get_boot_ns() },
        // SAFETY: helper with no argument; kprobes run in process context.
        cgroup_id: unsafe { bpf_get_current_cgroup_id() },
        data_len: len,
        direction,
        _padding: [0; 3],
        flow,
    };
    let mut record = BpfDynptr::uninit();
    let rec = (&raw mut record).cast::<bpf_dynptr>();
    let events = core::ptr::from_ref(&EVENTS).cast_mut().cast::<c_void>();
    // SAFETY: as in `emit_dlp_record`: `events` is the ring buffer definition
    // the loader patches into its fd, `rec` an uninitialised slot here.
    let reserved =
        unsafe { generated::bpf_ringbuf_reserve_dynptr(events, header_len + len, 0, rec) };
    if reserved != 0 {
        // SAFETY: a reserved dynptr is released on every path, a failed
        // reservation included.
        unsafe { generated::bpf_ringbuf_discard_dynptr(rec, 0) };
        increment_metric(DLP_METRIC_EVENTS_DROPPED);
        return false;
    }

    let mut written: u32 = 0;
    let mut left = moved;
    let mut index: u64 = 0;
    while index < DLP_KTLS_IOVEC_SEGMENTS && written < len {
        let run = match ktls_run(iter, index, left) {
            Ok(Some(run)) => run,
            Ok(None) | Err(()) => break,
        };
        index += 1;
        left -= run.len;
        if run.len == 0 {
            continue;
        }
        let room = u64::from(len - written);
        let take = if run.len < room { run.len } else { room };
        // SAFETY: the kernel checks `header_len + written + take` against
        // the dynptr's size and reads the user page without faulting; a
        // null base fails the read like any unmapped address.
        let read = unsafe {
            ebpf_helpers::kfuncs::bpf_probe_read_user_dynptr(
                (&raw mut record),
                u64::from(header_len + written),
                take,
                run.base as *const c_void,
            )
        };
        if read != 0 {
            written = 0;
            break;
        }
        written += take as u32;
    }
    // SAFETY: `rec` is the dynptr reserved above; `header` is a live stack
    // value of `header_len` bytes, written at offset 0.
    let header_written = unsafe {
        generated::bpf_dynptr_write(
            rec,
            0,
            (&raw mut header).cast::<c_void>(),
            u64::from(header_len),
            0,
        )
    };
    if written != len || header_written != 0 {
        // SAFETY: `rec` was reserved above and not yet released.
        unsafe { generated::bpf_ringbuf_discard_dynptr(rec, 0) };
        increment_metric(DLP_METRIC_ERRORS);
        return false;
    }
    // SAFETY: `rec` was reserved above and not yet released.
    unsafe { generated::bpf_ringbuf_submit_dynptr(rec, submit_flags(avail_data(&EVENTS))) };
    true
}

#[inline(always)]
fn try_ktls_sendmsg(ctx: &ProbeContext) -> Result<(), ()> {
    // tls_sw_sendmsg(struct sock *sk, struct msghdr *msg, size_t size)
    //   arg(0) = sk, arg(1) = msg, arg(2) = size
    //
    // The socket is recorded before the suppression test, because a library
    // uprobe that already took these bytes emitted its event without a
    // destination and the next one of its writes is what this recording is
    // for. Recording is still inside the scope test: another tenant's socket
    // is not read at all.
    let sk: u64 = ctx.arg(0).unwrap_or(0);
    let socket = match read_sock(sk) {
        Ok(socket) if in_scope() => {
            record_task_socket(&socket);
            socket
        }
        _ => DlpSocket::default(),
    };

    let msg: u64 = ctx.arg(1).ok_or(())?;
    if msg == 0 {
        return Ok(());
    }

    let iter = match ktls_iter(msg) {
        Ok(Some(iter)) => iter,
        // Either the offsets were never pushed or the iterator holds no user
        // buffer. Both leave this call unread, and neither is an error;
        // inside a probed write it is that write's own bytes, already scanned.
        Ok(None) | Err(()) => {
            if ktls_send_recently_captured() {
                increment_metric(DLP_METRIC_KTLS_SUPPRESSED);
            } else {
                increment_metric(DLP_METRIC_KTLS_UNREADABLE);
            }
            return Ok(());
        }
    };

    // Stand down only for the very bytes a library uprobe scanned: a send of
    // anything else, inside the window or not, is read here.
    ktls_emit(&iter, iter.count, DLP_DIRECTION_WRITE, socket);
    Ok(())
}

#[inline(always)]
fn try_ktls_recvmsg_entry(ctx: &ProbeContext) -> Result<(), ()> {
    // tls_sw_recvmsg(struct sock *sk, struct msghdr *msg, size_t len,
    //                int flags, int *addr_len)
    //   arg(0) = sk, arg(1) = msg
    let sk: u64 = ctx.arg(0).unwrap_or(0);
    let socket = match read_sock(sk) {
        Ok(socket) if in_scope() => {
            record_task_socket(&socket);
            Some(socket)
        }
        _ => None,
    };

    if ssl_read_frame_open() {
        // The library probe reports these bytes at its return; what it cannot
        // see is the socket, which this call is reading off, so it is handed
        // to the `SSL_read` frame open on this thread. A receive outside any
        // such frame, a direct `recv` on the kernel TLS socket, is read here.
        if let Some(socket) = socket {
            let pid_tgid = bpf_get_current_pid_tgid();
            let _ = SSL_READ_SOCKET.insert(&pid_tgid, &socket, 0);
        }
        increment_metric(DLP_METRIC_KTLS_SUPPRESSED);
        return Ok(());
    }

    let msg: u64 = ctx.arg(1).ok_or(())?;
    if msg == 0 {
        return Ok(());
    }

    let iter = match ktls_iter(msg) {
        Ok(Some(iter)) => iter,
        // Either the offsets were never pushed or the iterator holds no user
        // buffer. Both leave this call unread, and neither is an error.
        Ok(None) | Err(()) => {
            increment_metric(DLP_METRIC_KTLS_UNREADABLE);
            return Ok(());
        }
    };

    let pid_tgid = bpf_get_current_pid_tgid();
    let _ = KTLS_READ_ARGS.insert(&pid_tgid, &iter, 0);
    match socket {
        Some(socket) => {
            let _ = KTLS_READ_SOCKET.insert(&pid_tgid, &socket, 0);
        }
        None => {
            let _ = KTLS_READ_SOCKET.remove(&pid_tgid);
        }
    }
    Ok(())
}

#[inline(always)]
fn try_ktls_recvmsg_ret(ctx: &RetProbeContext) -> Result<(), ()> {
    let pid_tgid = bpf_get_current_pid_tgid();
    let iter_ptr = KTLS_READ_ARGS.get_ptr(&pid_tgid).ok_or(())?;
    let iter = unsafe { *iter_ptr };
    let _ = KTLS_READ_ARGS.remove(&pid_tgid);

    let socket = match KTLS_READ_SOCKET.get_ptr(&pid_tgid) {
        Some(socket_ptr) => unsafe { *socket_ptr },
        None => DlpSocket::default(),
    };
    let _ = KTLS_READ_SOCKET.remove(&pid_tgid);

    let ret: i32 = ctx.ret();
    if ret <= 0 {
        return Ok(());
    }

    // The kernel decrypted `ret` bytes into the runs, in order.
    let moved = if (ret as u64) < iter.count {
        ret as u64
    } else {
        iter.count
    };
    ktls_emit(&iter, moved, DLP_DIRECTION_READ, socket);
    Ok(())
}

/// Emit a `DlpEvent` to the EVENTS `RingBuf`, picking a shape:
/// - `data_len <= 256` -> `DlpEventSmall` (328 bytes)
/// - `data_len > 256`, whole record on -> header plus up to
///   `DLP_RECORD_BYTES` of plaintext, reserved at the size it needs
/// - otherwise -> `DlpEvent` (4168 bytes, bounded copy of 4,096)
///
/// # Two reservations
///
/// `bpf_ringbuf_reserve` takes its size as a verifier constant, which is what
/// `reserve_untyped::<T>` gives, so the typed events come in fixed tiers.
/// `bpf_ringbuf_reserve_dynptr` takes a runtime size, and
/// `bpf_probe_read_user_dynptr` (kernel 6.16) reads user memory straight into
/// it with the range checked by the kernel at run time rather than proved
/// against a stack array: that pair is what lets one event hold a whole TLS
/// record. The kfunc is a `bpf_probe_read_user` underneath and does not sleep,
/// so uprobes and kprobes may call it; `bpf_copy_from_user_dynptr` is marked
/// `KF_SLEEPABLE` and is refused from both. A kernel without the kfunc, or a
/// read that fails, takes the bounded copy instead.
///
/// The copy length is separate from the reservation size: it is clamped to
/// `data_len` capped at the tier's excerpt, so only bytes the SSL buffer holds
/// are read, never adjacent process memory. `data_len` in the header tells
/// userspace how many of the excerpt bytes are meaningful.
///
/// `flow` is the socket the caller could account for, already carrying how it
/// came by it. A default `DlpSocket` means the probe had no socket, and that
/// is what the event says: a zeroed block whose `source` is
/// `DLP_FLOW_SOURCE_NONE`, which userspace drops rather than reading as
/// `0.0.0.0:0`.
#[inline(always)]
fn emit_dlp_event(user_buf: *const u8, data_len: u32, direction: u8, flow: DlpSocket) {
    if !in_scope() {
        increment_metric(DLP_METRIC_OUT_OF_SCOPE);
        return;
    }
    if !within_process_budget() {
        increment_metric(DLP_METRIC_OVER_BUDGET);
        return;
    }
    if data_len <= DLP_SMALL_EXCERPT as u32 {
        emit_dlp_small(user_buf, data_len, direction, flow);
        return;
    }
    let limit = match DLP_RECORD_BYTES.get(0) {
        Some(l) => *l,
        None => 0,
    };
    if limit > DLP_MAX_EXCERPT as u32 && emit_dlp_record(user_buf, data_len, direction, flow, limit)
    {
        return;
    }
    emit_dlp_full(user_buf, data_len, direction, flow);
}

/// Whether the calling process may emit one more event in its current window.
///
/// The ring buffer is shared by every process on the node, so without a
/// budget one process writing TLS fast enough keeps it full and every other
/// process's plaintext is dropped unread. A process that cannot be tracked
/// (its state could not be inserted) is admitted: the budget limits a noisy
/// process, it never decides that a quiet one goes unseen.
#[inline(always)]
fn within_process_budget() -> bool {
    let budget = match DLP_PROCESS_BUDGET.get(0) {
        Some(b) => *b,
        None => 0,
    };
    if budget == 0 {
        return true;
    }
    let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
    // SAFETY: helper with no argument, callable from any probe.
    let now = unsafe { bpf_ktime_get_boot_ns() };
    if let Some(state) = DLP_PROCESS_BUDGET_STATE.get_ptr_mut(&tgid) {
        // SAFETY: the pointer came from a lookup on this map and the value
        // stays valid for the length of this program.
        return dlp_budget_admit(unsafe { &mut *state }, now, budget);
    }
    let mut state = DlpProcessBudget::default();
    let admitted = dlp_budget_admit(&mut state, now, budget);
    let _ = DLP_PROCESS_BUDGET_STATE.insert(&tgid, &state, 0);
    admitted
}

/// Whole-record DLP event: a `DlpRecordHeader` and then up to `limit` bytes of
/// plaintext, in one ring buffer reservation of exactly that size.
///
/// Returns `false` only when the user read failed, with the reservation
/// discarded, so the caller falls back to the bounded copy; a reservation the
/// ring buffer refused is counted as dropped and returns `true`, because the
/// bounded copy would be refused for the same reason.
///
/// The dynptr is created and consumed in this one frame and only reached
/// through `&raw mut`, because the verifier tracks it by stack slot and
/// rejects one that moved.
#[inline(never)]
fn emit_dlp_record(
    user_buf: *const u8,
    data_len: u32,
    direction: u8,
    flow: DlpSocket,
    limit: u32,
) -> bool {
    let cap = if limit > DLP_RECORD_MAX {
        DLP_RECORD_MAX
    } else {
        limit
    };
    let len = if data_len > cap { cap } else { data_len };
    let header_len = size_of::<DlpRecordHeader>() as u32;
    let pid_tgid = current_pid_tgid();
    let mut header = DlpRecordHeader {
        pid: pid_tgid as u32,
        tgid: (pid_tgid >> 32) as u32,
        // SAFETY: helper with no argument, callable from any probe.
        timestamp_ns: unsafe { bpf_ktime_get_boot_ns() },
        // SAFETY: helper with no argument; uprobes and kprobes run in process
        // context, so the task it reads is the traced one.
        cgroup_id: unsafe { bpf_get_current_cgroup_id() },
        data_len,
        direction,
        _padding: [0; 3],
        flow,
    };
    let mut record = BpfDynptr::uninit();
    let rec = (&raw mut record).cast::<bpf_dynptr>();
    let events = core::ptr::from_ref(&EVENTS).cast_mut().cast::<c_void>();
    // SAFETY: `events` is the address of the `.maps` ring buffer definition,
    // which the loader patches into the map fd the helper expects; `rec` is
    // an uninitialised dynptr slot in this frame that the helper initialises.
    let reserved =
        unsafe { generated::bpf_ringbuf_reserve_dynptr(events, header_len + len, 0, rec) };
    if reserved != 0 {
        // SAFETY: the kernel requires a reserved dynptr to be released on
        // every path, failed reservations included, and discarding a null
        // dynptr is a no-op.
        unsafe { generated::bpf_ringbuf_discard_dynptr(rec, 0) };
        increment_metric(DLP_METRIC_EVENTS_DROPPED);
        return true;
    }
    // SAFETY: `rec` is the dynptr reserved above, `header_len` bytes fit at
    // offset 0 of a reservation of `header_len + len`, and `header` is a live
    // stack value of exactly that size.
    let written = unsafe {
        generated::bpf_dynptr_write(
            rec,
            0,
            (&raw mut header).cast::<c_void>(),
            u64::from(header_len),
            0,
        )
    };
    // SAFETY: the kernel checks `header_len + len` against the dynptr's size
    // and reads the user page without faulting; `user_buf` is the traced
    // call's own buffer, holding at least `data_len >= len` bytes.
    let read = unsafe {
        ebpf_helpers::kfuncs::bpf_probe_read_user_dynptr(
            (&raw mut record),
            u64::from(header_len),
            u64::from(len),
            user_buf.cast::<c_void>(),
        )
    };
    if written != 0 || read != 0 {
        // SAFETY: `rec` was reserved above and not yet released.
        unsafe { generated::bpf_ringbuf_discard_dynptr(rec, 0) };
        return false;
    }
    // SAFETY: `rec` was reserved above and not yet released.
    unsafe { generated::bpf_ringbuf_submit_dynptr(rec, submit_flags(avail_data(&EVENTS))) };
    true
}

/// Small DLP event (328 bytes): for SSL payloads ≤ 256 bytes.
///
/// `#[inline(never)]` gives this function its own stack frame, reducing
/// per-function verifier complexity and keeping it separate from the
/// full-size path.
#[inline(never)]
fn emit_dlp_small(user_buf: *const u8, data_len: u32, direction: u8, flow: DlpSocket) {
    if let Some(mut entry) = EVENTS.reserve_untyped::<DlpEventSmall>(0) {
        let ptr = entry.as_mut_ptr();
        let pid_tgid = current_pid_tgid();
        unsafe {
            (*ptr).pid = pid_tgid as u32;
            (*ptr).tgid = (pid_tgid >> 32) as u32;
            (*ptr).timestamp_ns = bpf_ktime_get_boot_ns();
            // Uprobes always run in process context, so cgroup_id is
            // reliably populated on cgroup v2 systems.
            (*ptr).cgroup_id = bpf_get_current_cgroup_id();
            (*ptr).data_len = data_len;
            (*ptr).direction = direction;
            (*ptr)._padding = [0; 3];
            (*ptr).flow = flow;
            if !clear_excerpt((*ptr).data_excerpt.as_mut_ptr(), DLP_SMALL_EXCERPT as u32) {
                entry.discard(0);
                increment_metric(DLP_METRIC_ERRORS);
                return;
            }
            // Read only the bytes the payload actually holds - never the
            // full excerpt - so we don't capture adjacent process memory past
            // the SSL buffer. This is `#[inline(never)]`, so the caller's
            // `data_len <= DLP_SMALL_EXCERPT` invariant is lost across the
            // frame and a plain branch leaves the helper reading the unmasked
            // register ("R2 min value is negative"); the explicit AND restores
            // the bound the verifier needs to accept a runtime length. A
            // payload of exactly DLP_SMALL_EXCERPT bytes copies the first
            // DLP_SMALL_EXCERPT-1 (the buffer is pre-zeroed, so the last byte
            // stays 0) - acceptable for an excerpt preview.
            let copy_len = (if data_len >= DLP_SMALL_EXCERPT as u32 {
                DLP_SMALL_EXCERPT as u32 - 1
            } else {
                data_len
            }) & (DLP_SMALL_EXCERPT as u32 - 1);
            if copy_len > 0
                && generated::bpf_probe_read_user(
                    (*ptr).data_excerpt.as_mut_ptr() as *mut c_void,
                    copy_len,
                    user_buf as *const c_void,
                ) != 0
            {
                // A page not resident or an address gone: an excerpt of zeros
                // would read as a clean payload, so the event is not sent.
                entry.discard(0);
                increment_metric(DLP_METRIC_ERRORS);
                return;
            }
        }
        entry.submit(submit_flags(avail_data(&EVENTS)));
    } else {
        increment_metric(DLP_METRIC_EVENTS_DROPPED);
    }
}

/// Full DLP event (4168 bytes): for SSL payloads > 256 bytes.
///
/// Emitted via RingBuf. Arena zero-copy is not available: the eBPF
/// arena pointer returned by `bpf_arena_alloc_pages` stays an untyped
/// scalar on the Rust `bpfel` target (no `addr_space_cast`), so the
/// verifier rejects any write through it.
#[inline(never)]
fn emit_dlp_full(user_buf: *const u8, data_len: u32, direction: u8, flow: DlpSocket) {
    if let Some(mut entry) = EVENTS.reserve_untyped::<DlpEvent>(0) {
        let ptr = entry.as_mut_ptr();
        let pid_tgid = current_pid_tgid();
        unsafe {
            (*ptr).pid = pid_tgid as u32;
            (*ptr).tgid = (pid_tgid >> 32) as u32;
            (*ptr).timestamp_ns = bpf_ktime_get_boot_ns();
            (*ptr).cgroup_id = bpf_get_current_cgroup_id();
            (*ptr).data_len = data_len;
            (*ptr).direction = direction;
            (*ptr)._padding = [0; 3];
            (*ptr).flow = flow;
            if !clear_excerpt((*ptr).data_excerpt.as_mut_ptr(), DLP_MAX_EXCERPT as u32) {
                entry.discard(0);
                increment_metric(DLP_METRIC_ERRORS);
                return;
            }
            // Clamp the read to the payload length (capped at the excerpt
            // size) so we never copy adjacent process memory past the SSL
            // buffer. The clamp keeps copy_len <= the destination size,
            // which the verifier needs to accept a runtime length.
            let copy_len = if data_len > DLP_MAX_EXCERPT as u32 {
                DLP_MAX_EXCERPT as u32
            } else {
                data_len
            };
            if copy_len > 0
                && generated::bpf_probe_read_user(
                    (*ptr).data_excerpt.as_mut_ptr() as *mut c_void,
                    copy_len,
                    user_buf as *const c_void,
                ) != 0
            {
                // A page not resident or an address gone: an excerpt of zeros
                // would read as a clean payload, so the event is not sent.
                entry.discard(0);
                increment_metric(DLP_METRIC_ERRORS);
                return;
            }
        }
        entry.submit(submit_flags(avail_data(&EVENTS)));
    } else {
        increment_metric(DLP_METRIC_EVENTS_DROPPED);
    }
}

/// Clear `len` bytes at `dst` by copying them from `DLP_ZEROES`.
///
/// One helper call rather than a store loop: the verifier walks a loop once
/// per path that reaches it, and a 4,096-byte excerpt reached from every run
/// of a vectored kernel TLS call exceeded its instruction budget. Returns
/// `false` when the copy did not happen, so the caller sends nothing rather
/// than an excerpt with a stale tail.
///
/// # Safety
///
/// `dst` must be valid for writes of `len` bytes, `len <= DLP_MAX_EXCERPT`.
#[inline(always)]
unsafe fn clear_excerpt(dst: *mut u8, len: u32) -> bool {
    let Some(zeroes) = DLP_ZEROES.get_ptr(0) else {
        return false;
    };
    // SAFETY: `zeroes` is a map value of `DLP_MAX_EXCERPT` bytes, `dst` is
    // vouched for by the caller, and the helper bounds the read by `len`.
    unsafe {
        generated::bpf_probe_read_kernel(dst.cast::<c_void>(), len, zeroes.cast::<c_void>()) == 0
    }
}

/// Increment a per-CPU metric counter.
#[inline(always)]
fn increment_metric(index: u32) {
    increment_metric!(DLP_METRICS, index);
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
