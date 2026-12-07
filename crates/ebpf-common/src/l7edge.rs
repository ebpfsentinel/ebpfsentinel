//! The first-segment reader: L7 rules judged before the server sees the request.
//!
//! `tc-ids` hands the first segment carrying data of a connection to this
//! reader, which extracts the HTTP/1.x method, path and `Host`, or the TLS
//! `ClientHello` server name, then walks an ordered list of compiled rules,
//! first match deciding. The same functions run in the kernel (one step per
//! `bpf_loop` iteration) and in user space (a plain loop), so the fixtures and
//! the property tests exercise the code the kernel runs.
//!
//! The governing rule: the kernel refuses a subset of what the agent refuses.
//! A field is `Known` only when the agent, parsing the same bytes or more of
//! them, reads the same value; `Absent` only when it reads none; anything
//! that would depend on bytes past the window is `Unknown`, and a rule that
//! needs an unknown field stops the walk and lets the segment pass.
//!
//! Every read of the buffer is masked to its size and every write to a field
//! to the field's size, so the verifier sees a bounded offset whatever the
//! scan state holds.

/// Bytes of the first segment the reader copies and reads.
pub const EDGE_BUF: usize = 1024;
const EDGE_MASK: usize = EDGE_BUF - 1;
/// Bytes kept of a path, a host or a server name.
pub const EDGE_FIELD: usize = 128;
const FIELD_MASK: usize = EDGE_FIELD - 1;
/// Bytes kept of a method.
pub const EDGE_METHOD: usize = 16;
const METHOD_MASK: usize = EDGE_METHOD - 1;
/// Rules the kernel list holds.
pub const EDGE_MAX_RULES: u32 = 64;
/// Steps the reader runs at most: every step consumes at least one byte.
pub const EDGE_STEPS: u32 = EDGE_BUF as u32 + 1;
/// Handshakes waiting for their first data segment.
pub const L7_EDGE_OPEN_MAX_ENTRIES: u32 = 16_384;

/// Protocol the segment was read as, and the kind of a compiled rule.
pub const EDGE_PROTO_NONE: u8 = 0;
pub const EDGE_PROTO_HTTP: u8 = 1;
pub const EDGE_PROTO_TLS: u8 = 2;
/// A rule for another protocol: it never matches a segment the reader judges.
pub const EDGE_KIND_OTHER: u8 = 3;

/// State of the host (HTTP `Host` or TLS server name).
pub const FIELD_UNKNOWN: u8 = 0;
pub const FIELD_KNOWN: u8 = 1;
pub const FIELD_ABSENT: u8 = 2;

/// Why the reader could not judge.
pub const UNREAD_NONE: u8 = 0;
/// A field ran past the bytes the reader holds.
pub const UNREAD_SEGMENTED: u8 = 1;
/// A host or server name past `EDGE_FIELD` bytes.
pub const UNREAD_TOO_LONG: u8 = 2;
/// A host or server name with a byte outside ASCII.
pub const UNREAD_NON_ASCII: u8 = 3;
/// Neither an HTTP/1.x request nor a TLS `ClientHello`.
pub const UNREAD_NOT_HTTP1_TLS: u8 = 4;
pub const UNREAD_REASON_COUNT: u8 = 5;

/// Action of a compiled rule.
pub const EDGE_ACTION_DENY: u8 = 1;
pub const EDGE_ACTION_ALLOW: u8 = 2;
pub const EDGE_ACTION_LOG: u8 = 3;

/// How a rule compares the host.
pub const HOST_ANY: u8 = 0;
/// The whole value equals the pattern.
pub const HOST_EXACT: u8 = 1;
/// The value ends with the pattern (`*.x` compiles to `.x`).
pub const HOST_SUFFIX: u8 = 2;
/// The value starts with the pattern (`x.*` compiles to `x.`).
pub const HOST_PREFIX: u8 = 3;
/// The value, cut at its first `:`, ends with the pattern: a narrower test
/// than the agent's substring, which it implies.
pub const HOST_TAIL: u8 = 4;

/// Outcome of the walk.
pub const EDGE_VERDICT_NONE: u8 = 0;
pub const EDGE_VERDICT_REFUSED: u8 = 1;
pub const EDGE_VERDICT_ALLOWED: u8 = 2;
pub const EDGE_VERDICT_LOGGED: u8 = 3;
pub const EDGE_VERDICT_UNMATCHED: u8 = 4;
pub const EDGE_VERDICT_UNREAD: u8 = 5;

/// Slots of `L7_EDGE_STATS`: one per verdict, then one per unread reason,
/// then the refusals answered without RST.
pub const EDGE_STAT_REFUSED: u32 = 0;
pub const EDGE_STAT_ALLOWED: u32 = 1;
pub const EDGE_STAT_LOGGED: u32 = 2;
pub const EDGE_STAT_UNMATCHED: u32 = 3;
pub const EDGE_STAT_UNREAD: u32 = 4;
/// Add an `UNREAD_*` reason (1 to 4).
pub const EDGE_STAT_UNREAD_BASE: u32 = 4;
pub const EDGE_STAT_RST_RATE_LIMITED: u32 = 9;
pub const EDGE_STAT_COUNT: u32 = 10;

/// The stat slot a verdict is counted in.
#[inline(always)]
pub const fn verdict_stat(verdict: u8) -> Option<u32> {
    match verdict {
        EDGE_VERDICT_REFUSED => Some(EDGE_STAT_REFUSED),
        EDGE_VERDICT_ALLOWED => Some(EDGE_STAT_ALLOWED),
        EDGE_VERDICT_LOGGED => Some(EDGE_STAT_LOGGED),
        EDGE_VERDICT_UNMATCHED => Some(EDGE_STAT_UNMATCHED),
        EDGE_VERDICT_UNREAD => Some(EDGE_STAT_UNREAD),
        _ => None,
    }
}

/// The stat slot an unread reason is counted in.
#[inline(always)]
pub const fn reason_stat(reason: u8) -> Option<u32> {
    if reason == UNREAD_NONE || reason >= UNREAD_REASON_COUNT {
        None
    } else {
        Some(EDGE_STAT_UNREAD_BASE + reason as u32)
    }
}

/// One compiled rule of `L7_EDGE_RULES`. Text patterns are ASCII, stored
/// lowercased; addresses use the `FlowMeta` layout of `tc-ids` (an IPv4
/// address in the first word, every word in host order).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct EdgeRule {
    /// Identifies the rule in the verdict, as `L7_DENIED_FLOWS` does.
    pub rule_hash: u32,
    pub kind: u8,
    pub action: u8,
    pub host_mode: u8,
    /// 0 for no source network, 4 or 6 for its family.
    pub src_family: u8,
    pub dst_family: u8,
    pub src_prefix: u8,
    pub dst_prefix: u8,
    /// 0 for any method.
    pub method_len: u8,
    /// 0 for any path.
    pub path_len: u8,
    pub host_len: u8,
    pub _pad: [u8; 2],
    pub port_lo: u16,
    pub port_hi: u16,
    pub src_addr: [u32; 4],
    pub dst_addr: [u32; 4],
    pub method: [u8; EDGE_METHOD],
    pub path: [u8; EDGE_FIELD],
    pub host: [u8; EDGE_FIELD],
}

impl EdgeRule {
    /// A rule matching any segment of `kind` on any port, before patterns.
    pub const fn any(kind: u8, action: u8, rule_hash: u32) -> Self {
        Self {
            rule_hash,
            kind,
            action,
            host_mode: HOST_ANY,
            src_family: 0,
            dst_family: 0,
            src_prefix: 0,
            dst_prefix: 0,
            method_len: 0,
            path_len: 0,
            host_len: 0,
            _pad: [0; 2],
            port_lo: 0,
            port_hi: u16::MAX,
            src_addr: [0; 4],
            dst_addr: [0; 4],
            method: [0; EDGE_METHOD],
            path: [0; EDGE_FIELD],
            host: [0; EDGE_FIELD],
        }
    }
}

/// Addresses and port of the segment judged.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct EdgeFlow {
    pub src_addr: [u32; 4],
    pub dst_addr: [u32; 4],
    pub dst_port: u16,
    /// 4 or 6.
    pub family: u8,
    pub _pad: u8,
}

/// What the reader extracted.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct EdgeFields {
    pub proto: u8,
    pub host_state: u8,
    /// Why the protocol or the host is unknown.
    pub reason: u8,
    pub method_len: u8,
    /// Bytes of the path kept (at most `EDGE_FIELD`).
    pub path_len: u8,
    pub host_len: u8,
    /// Length of the host before its first `:` (the port).
    pub host_cut: u8,
    pub _pad: u8,
    /// Length of the whole path, kept or not.
    pub path_total: u32,
    pub method: [u8; EDGE_METHOD],
    pub path: [u8; EDGE_FIELD],
    /// Lowercased.
    pub host: [u8; EDGE_FIELD],
}

/// Where the reader is.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct EdgeScan {
    pub state: u8,
    /// The request line ended (HTTP) or the record was understood (TLS).
    pub head_done: u8,
    /// Bytes of the `host` name matched so far, or a set cut (HTTP).
    pub aux: u8,
    /// Which TLS bounds are the agent's: `CERTAIN_HS` for the handshake
    /// end, `CERTAIN_EXT` for the extension list end.
    pub certain: u8,
    pub pos: u32,
    pub len: u32,
    /// Bytes of the host value taken so far (HTTP), or copy end (TLS).
    pub vlen: u32,
    /// End of the extension list (TLS).
    pub ext_end: u32,
    /// End of the handshake body, clamped to the bytes held (TLS).
    pub hs_end: u32,
}

/// The verdict of the walk.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct EdgeOutcome {
    pub verdict: u8,
    pub reason: u8,
    pub _pad: u16,
    pub rule_hash: u32,
    /// Rules in the list.
    pub count: u32,
}

/// Everything one judgement needs, in one per-CPU slot in the kernel.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct EdgeWork {
    pub buf: [u8; EDGE_BUF],
    pub scan: EdgeScan,
    pub fields: EdgeFields,
    pub flow: EdgeFlow,
    pub outcome: EdgeOutcome,
}

impl EdgeWork {
    pub const fn new() -> Self {
        Self {
            buf: [0; EDGE_BUF],
            scan: EdgeScan {
                state: 0,
                head_done: 0,
                aux: 0,
                certain: 0,
                pos: 0,
                len: 0,
                vlen: 0,
                ext_end: 0,
                hs_end: 0,
            },
            fields: EdgeFields {
                proto: EDGE_PROTO_NONE,
                host_state: FIELD_UNKNOWN,
                reason: UNREAD_NONE,
                method_len: 0,
                path_len: 0,
                host_len: 0,
                host_cut: 0,
                _pad: 0,
                path_total: 0,
                method: [0; EDGE_METHOD],
                path: [0; EDGE_FIELD],
                host: [0; EDGE_FIELD],
            },
            flow: EdgeFlow {
                src_addr: [0; 4],
                dst_addr: [0; 4],
                dst_port: 0,
                family: 0,
                _pad: 0,
            },
            outcome: EdgeOutcome {
                verdict: EDGE_VERDICT_NONE,
                reason: UNREAD_NONE,
                _pad: 0,
                rule_hash: 0,
                count: 0,
            },
        }
    }
}

impl Default for EdgeWork {
    fn default() -> Self {
        Self::new()
    }
}

// ── Scan states ─────────────────────────────────────────────────────

const S_DONE: u8 = 0;
const S_PATH: u8 = 1;
const S_VERSION: u8 = 2;
const S_LINE: u8 = 3;
const S_LEAD: u8 = 4;
const S_NAME: u8 = 5;
const S_TRAIL: u8 = 6;
const S_SKIP: u8 = 7;
const S_VAL_LEAD: u8 = 8;
const S_VAL: u8 = 9;
const S_EXT: u8 = 10;
const S_COPY: u8 = 11;

const NOT_CR: u8 = 0;
const CRLF: u8 = 1;
const CR_LONE: u8 = 2;
/// A CR on the last byte held: whether a LF follows is not known.
const CR_CUT: u8 = 3;

const HOST_NAME: [u8; 4] = *b"host";

#[inline(always)]
const fn lower(b: u8) -> u8 {
    if b >= b'A' && b <= b'Z' { b | 0x20 } else { b }
}

#[inline(always)]
const fn ows(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

#[inline(always)]
fn at(w: &EdgeWork, pos: u32) -> u8 {
    w.buf[pos as usize & EDGE_MASK]
}

#[inline(always)]
fn be16(w: &EdgeWork, pos: u32) -> u32 {
    (u32::from(at(w, pos)) << 8) | u32::from(at(w, pos + 1))
}

/// Fill the work slot's buffer from `payload` (user space; the kernel loads
/// the bytes itself) and set the length the reader holds.
pub fn load(w: &mut EdgeWork, payload: &[u8]) {
    let n = if payload.len() > EDGE_BUF {
        EDGE_BUF
    } else {
        payload.len()
    };
    let mut i = 0;
    while i < n {
        w.buf[i & EDGE_MASK] = payload[i];
        i += 1;
    }
    w.scan.len = n as u32;
}

/// Reset everything but the buffer and its length, then decide the protocol
/// and set the scan up. `w.scan.len` holds the number of bytes loaded.
#[inline(always)]
pub fn edge_start(w: &mut EdgeWork) {
    let len = w.scan.len;
    w.scan = EdgeScan {
        len,
        ..EdgeScan::default()
    };
    w.fields.proto = EDGE_PROTO_NONE;
    w.fields.host_state = FIELD_UNKNOWN;
    w.fields.reason = UNREAD_NONE;
    w.fields.method_len = 0;
    w.fields.path_len = 0;
    w.fields.host_len = 0;
    w.fields.host_cut = 0;
    w.fields.path_total = 0;
    w.outcome.verdict = EDGE_VERDICT_NONE;
    w.outcome.reason = UNREAD_NONE;
    w.outcome.rule_hash = 0;
    if len == 0 {
        stop_proto(w, UNREAD_NOT_HTTP1_TLS);
        return;
    }
    if at(w, 0) == 0x16 {
        tls_start(w);
    } else {
        http_start(w);
    }
}

#[inline(always)]
fn stop_proto(w: &mut EdgeWork, reason: u8) {
    w.fields.proto = EDGE_PROTO_NONE;
    w.fields.reason = reason;
    w.scan.state = S_DONE;
}

#[inline(always)]
fn stop_host(w: &mut EdgeWork, state: u8, reason: u8) {
    w.fields.host_state = state;
    w.fields.reason = reason;
    w.scan.state = S_DONE;
}

/// One step of the reader. Returns `true` once the reader is done.
#[inline(always)]
pub fn edge_step(w: &mut EdgeWork) -> bool {
    match w.scan.state {
        S_DONE => true,
        S_EXT => {
            tls_ext_step(w);
            w.scan.state == S_DONE
        }
        S_COPY => {
            tls_copy_step(w);
            w.scan.state == S_DONE
        }
        _ => {
            http_step(w);
            w.scan.state == S_DONE
        }
    }
}

/// Close a scan the step budget ended: what was not decided is unknown.
#[inline(always)]
pub fn edge_finish(w: &mut EdgeWork) {
    if w.scan.state == S_DONE {
        return;
    }
    if w.scan.head_done == 0 {
        stop_proto(w, UNREAD_SEGMENTED);
    } else {
        stop_host(w, FIELD_UNKNOWN, UNREAD_SEGMENTED);
    }
}

// ── HTTP/1.x ────────────────────────────────────────────────────────

/// The methods `detect_protocol` recognises, padded to eight bytes. A table
/// of byte arrays rather than of slices: a pointer stored in read-only data
/// is a plain number to the kernel's verifier, which will not follow it.
const METHODS: [[u8; 8]; 9] = [
    *b"GET\0\0\0\0\0",
    *b"POST\0\0\0\0",
    *b"PUT\0\0\0\0\0",
    *b"DELETE\0\0",
    *b"HEAD\0\0\0\0",
    *b"OPTIONS\0",
    *b"PATCH\0\0\0",
    *b"CONNECT\0",
    *b"TRACE\0\0\0",
];
const METHOD_LENS: [u8; 9] = [3, 4, 3, 6, 4, 7, 5, 7, 5];

#[inline(always)]
fn method_at_start(w: &EdgeWork, m: usize) -> bool {
    let method = &METHODS[m % METHODS.len()];
    let n = u32::from(METHOD_LENS[m % METHOD_LENS.len()]);
    if w.scan.len < n + 1 || at(w, n) != b' ' {
        return false;
    }
    let mut i = 0;
    while i < n as usize && i < method.len() {
        if lower(at(w, i as u32)) != lower(method[i]) {
            return false;
        }
        i += 1;
    }
    true
}

#[inline(always)]
fn http_start(w: &mut EdgeWork) {
    let len = w.scan.len;
    // The agent tests the SMB magic at bytes 4 to 8 before the methods, and
    // a path may begin with it.
    if len > 4 && at(w, 4) >= 0xfd {
        if len < 8 {
            stop_proto(w, UNREAD_SEGMENTED);
            return;
        }
        if at(w, 5) == b'S' && at(w, 6) == b'M' && at(w, 7) == b'B' {
            stop_proto(w, UNREAD_NOT_HTTP1_TLS);
            return;
        }
    }
    let mut found = 0usize;
    let mut m = 0;
    while m < METHODS.len() {
        if method_at_start(w, m) {
            found = usize::from(METHOD_LENS[m]);
            break;
        }
        m += 1;
    }
    if found == 0 {
        stop_proto(w, UNREAD_NOT_HTTP1_TLS);
        return;
    }
    let mut i = 0;
    while i < found && i < EDGE_METHOD {
        w.fields.method[i & METHOD_MASK] = at(w, i as u32);
        i += 1;
    }
    w.fields.method_len = found as u8;
    w.fields.proto = EDGE_PROTO_HTTP;
    w.scan.pos = found as u32 + 1;
    w.scan.state = S_PATH;
}

#[inline(always)]
fn cr_kind(w: &EdgeWork, pos: u32, b: u8) -> u8 {
    if b != b'\r' {
        NOT_CR
    } else if pos + 1 >= w.scan.len {
        CR_CUT
    } else if at(w, pos + 1) == b'\n' {
        CRLF
    } else {
        CR_LONE
    }
}

#[inline(always)]
fn http_step(w: &mut EdgeWork) {
    let pos = w.scan.pos;
    if pos >= w.scan.len || pos as usize >= EDGE_BUF {
        edge_finish(w);
        return;
    }
    let b = at(w, pos);
    let cr = cr_kind(w, pos, b);
    if cr == CR_CUT {
        edge_finish(w);
        return;
    }
    let state = w.scan.state;
    if cr == CRLF {
        w.scan.pos = pos + 2;
        match state {
            // "METHOD PATH" with no version is not a request to the agent.
            S_PATH => stop_proto(w, UNREAD_NOT_HTTP1_TLS),
            S_VERSION => {
                w.scan.head_done = 1;
                w.scan.state = S_LINE;
            }
            // The empty line: the head ended without a Host.
            S_LINE => stop_host(w, FIELD_ABSENT, UNREAD_NONE),
            S_VAL_LEAD | S_VAL => http_host_done(w),
            _ => w.scan.state = S_LINE,
        }
        return;
    }
    w.scan.pos = pos + 1;
    match state {
        S_PATH => {
            if b == b' ' {
                w.scan.state = S_VERSION;
            } else {
                let kept = w.fields.path_len as usize;
                if kept < EDGE_FIELD {
                    w.fields.path[kept & FIELD_MASK] = b;
                    w.fields.path_len = (kept + 1) as u8;
                }
                w.fields.path_total = w.fields.path_total.saturating_add(1);
            }
        }
        S_VERSION | S_SKIP => {}
        S_LINE | S_LEAD => {
            if ows(b) {
                w.scan.state = S_LEAD;
            } else if lower(b) == HOST_NAME[0] {
                w.scan.aux = 1;
                w.scan.state = S_NAME;
            } else {
                w.scan.state = S_SKIP;
            }
        }
        S_NAME => {
            let i = w.scan.aux as usize;
            if i < HOST_NAME.len() && lower(b) == HOST_NAME[i & 3] {
                w.scan.aux += 1;
                if w.scan.aux as usize == HOST_NAME.len() {
                    w.scan.state = S_TRAIL;
                }
            } else {
                w.scan.state = S_SKIP;
            }
        }
        S_TRAIL => {
            if b == b':' {
                w.scan.aux = 0;
                w.scan.state = S_VAL_LEAD;
            } else if !ows(b) {
                w.scan.state = S_SKIP;
            }
        }
        S_VAL_LEAD | S_VAL => {
            if state == S_VAL_LEAD && ows(b) {
                return;
            }
            w.scan.state = S_VAL;
            http_host_byte(w, b);
        }
        _ => edge_finish(w),
    }
}

#[inline(always)]
fn http_host_byte(w: &mut EdgeWork, b: u8) {
    if b >= 0x80 {
        stop_host(w, FIELD_UNKNOWN, UNREAD_NON_ASCII);
        return;
    }
    let i = w.scan.vlen as usize;
    if i >= EDGE_FIELD {
        stop_host(w, FIELD_UNKNOWN, UNREAD_TOO_LONG);
        return;
    }
    w.fields.host[i & FIELD_MASK] = lower(b);
    w.scan.vlen = (i + 1) as u32;
    if !ows(b) {
        w.fields.host_len = (i + 1) as u8;
    }
    if b == b':' && w.scan.aux == 0 {
        w.scan.aux = 1;
        w.fields.host_cut = i as u8;
    }
}

#[inline(always)]
fn http_host_done(w: &mut EdgeWork) {
    if w.scan.aux == 0 || w.fields.host_cut > w.fields.host_len {
        w.fields.host_cut = w.fields.host_len;
    }
    stop_host(w, FIELD_KNOWN, UNREAD_NONE);
}

// ── TLS ClientHello ─────────────────────────────────────────────────

/// Offset of the handshake body: record header (5) and handshake header (4).
const HS_START: u32 = 9;
const CERTAIN_HS: u8 = 1;
const CERTAIN_EXT: u8 = 2;

#[inline(always)]
fn tls_start(w: &mut EdgeWork) {
    let len = w.scan.len;
    if len < 3 {
        stop_proto(w, UNREAD_SEGMENTED);
        return;
    }
    if at(w, 1) != 0x03 || at(w, 2) < 0x01 || at(w, 2) > 0x04 {
        stop_proto(w, UNREAD_NOT_HTTP1_TLS);
        return;
    }
    if len < 5 {
        stop_proto(w, UNREAD_SEGMENTED);
        return;
    }
    // Every bound below is clamped to the bytes held, as the agent clamps to
    // the bytes it holds. The two agree only where the declared length fits
    // in the window; elsewhere an answer that depends on the clamp is
    // unknown.
    let rec_end = 5 + be16(w, 3);
    let rec_fits = rec_end <= len;
    let rec_avail_end = if rec_fits { rec_end } else { len };
    if rec_avail_end == 5 {
        stop_proto(
            w,
            if rec_fits {
                UNREAD_NOT_HTTP1_TLS
            } else {
                UNREAD_SEGMENTED
            },
        );
        return;
    }
    if at(w, 5) != 0x01 {
        stop_proto(w, UNREAD_NOT_HTTP1_TLS);
        return;
    }
    if rec_avail_end < HS_START {
        stop_proto(
            w,
            if rec_fits {
                UNREAD_NOT_HTTP1_TLS
            } else {
                UNREAD_SEGMENTED
            },
        );
        return;
    }
    let hs_len = (u32::from(at(w, 6)) << 16) | be16(w, 7);
    let hs_room = rec_avail_end - HS_START;
    let (hs_end, hs_certain) = if hs_len <= hs_room {
        (HS_START + hs_len, true)
    } else {
        (rec_avail_end, rec_fits)
    };
    if hs_end - HS_START < 34 {
        stop_proto(
            w,
            if hs_certain {
                UNREAD_NOT_HTTP1_TLS
            } else {
                UNREAD_SEGMENTED
            },
        );
        return;
    }
    // From here the agent reads a ClientHello; what is left is whether it
    // finds a server name.
    w.fields.proto = EDGE_PROTO_TLS;
    w.scan.head_done = 1;
    w.scan.certain = if hs_certain {
        CERTAIN_HS | CERTAIN_EXT
    } else {
        0
    };
    w.scan.hs_end = hs_end;
    let mut pos = HS_START + 34;
    // Session id.
    if pos >= hs_end {
        tls_no_sni(w);
        return;
    }
    pos += 1 + u32::from(at(w, pos));
    // Cipher suites.
    if pos + 2 > hs_end {
        tls_no_sni(w);
        return;
    }
    let cs_len = be16(w, pos);
    pos += 2;
    if cs_len > hs_end - pos {
        if !hs_certain {
            stop_host(w, FIELD_UNKNOWN, UNREAD_SEGMENTED);
            return;
        }
        pos = hs_end;
    } else {
        pos += cs_len;
    }
    // Compression methods.
    if pos >= hs_end {
        tls_no_sni(w);
        return;
    }
    pos += 1 + u32::from(at(w, pos));
    // Extensions.
    if pos + 2 > hs_end {
        tls_no_sni(w);
        return;
    }
    let ext_len = be16(w, pos);
    pos += 2;
    // The agent's list end is `pos + min(ext_len, its handshake end - pos)`:
    // the same as ours when the declared length fits in what we hold.
    let room = hs_end.saturating_sub(pos);
    if ext_len <= room {
        w.scan.ext_end = pos + ext_len;
        w.scan.certain |= CERTAIN_EXT;
    } else {
        w.scan.ext_end = pos + room;
    }
    w.scan.pos = pos;
    w.scan.state = S_EXT;
}

/// The agent finds no server name, if it reads what the reader read.
#[inline(always)]
fn tls_no_sni(w: &mut EdgeWork) {
    if w.scan.certain & CERTAIN_EXT != 0 {
        stop_host(w, FIELD_ABSENT, UNREAD_NONE);
    } else {
        stop_host(w, FIELD_UNKNOWN, UNREAD_SEGMENTED);
    }
}

#[inline(always)]
fn tls_ext_step(w: &mut EdgeWork) {
    let pos = w.scan.pos;
    let ext_end = w.scan.ext_end;
    if pos + 4 > ext_end {
        tls_no_sni(w);
        return;
    }
    let ext_type = be16(w, pos);
    let ext_len = be16(w, pos + 2);
    let data = pos + 4;
    // The agent bounds an extension's data by the list end: it hands its
    // extension walk the handshake cut at that end.
    let room = ext_end.saturating_sub(data);
    let data_len = if ext_len <= room {
        ext_len
    } else if w.scan.certain & CERTAIN_EXT != 0 {
        room
    } else {
        stop_host(w, FIELD_UNKNOWN, UNREAD_SEGMENTED);
        return;
    };
    if ext_type != 0 {
        w.scan.pos = data + data_len;
        return;
    }
    // The first server name extension decides, as in the agent: list length
    // (2), name type (1), name length (2), name.
    if data_len < 5 {
        stop_host(w, FIELD_ABSENT, UNREAD_NONE);
        return;
    }
    let name_len = be16(w, data + 3);
    if 5 + name_len > data_len {
        stop_host(w, FIELD_ABSENT, UNREAD_NONE);
        return;
    }
    if name_len as usize > EDGE_FIELD {
        stop_host(w, FIELD_UNKNOWN, UNREAD_TOO_LONG);
        return;
    }
    w.scan.pos = data + 5;
    w.scan.vlen = data + 5 + name_len;
    w.scan.state = S_COPY;
}

#[inline(always)]
fn tls_copy_step(w: &mut EdgeWork) {
    let pos = w.scan.pos;
    if pos >= w.scan.vlen || pos >= w.scan.len {
        let n = w.fields.host_len;
        w.fields.host_cut = n;
        stop_host(w, FIELD_KNOWN, UNREAD_NONE);
        return;
    }
    let b = at(w, pos);
    if b >= 0x80 {
        stop_host(w, FIELD_UNKNOWN, UNREAD_NON_ASCII);
        return;
    }
    let i = w.fields.host_len as usize;
    w.fields.host[i & FIELD_MASK] = lower(b);
    w.fields.host_len = (i + 1) as u8;
    w.scan.pos = pos + 1;
}

// ── Rules ───────────────────────────────────────────────────────────

pub const MATCH_NO: u8 = 0;
pub const MATCH_YES: u8 = 1;
/// The rule needs a field the reader does not hold.
pub const MATCH_UNKNOWN: u8 = 2;

#[inline(always)]
fn in_network(family: u8, net: &[u32; 4], prefix: u8, flow: &EdgeFlow, addr: &[u32; 4]) -> bool {
    if family == 0 {
        return true;
    }
    if family != flow.family {
        return false;
    }
    let mut word = 0usize;
    while word < 4 {
        let start = (word as u32) * 32;
        let prefix = u32::from(prefix);
        if prefix <= start {
            break;
        }
        let bits = if prefix - start >= 32 {
            32
        } else {
            prefix - start
        };
        let mask = if bits == 32 {
            u32::MAX
        } else {
            !(u32::MAX >> bits)
        };
        if (addr[word & 3] ^ net[word & 3]) & mask != 0 {
            return false;
        }
        word += 1;
    }
    true
}

/// `value[offset..offset + n]` equals `pattern[..n]`, the value folded to
/// lowercase (patterns are stored lowercased).
#[inline(always)]
fn equal_at(value: &[u8; EDGE_FIELD], offset: usize, pattern: &[u8; EDGE_FIELD], n: usize) -> bool {
    let mut k = 0usize;
    while k < EDGE_FIELD {
        if k >= n {
            break;
        }
        if lower(value[(offset + k) & FIELD_MASK]) != pattern[k & FIELD_MASK] {
            return false;
        }
        k += 1;
    }
    true
}

#[inline(always)]
fn host_matches(rule: &EdgeRule, f: &EdgeFields) -> bool {
    let pattern = rule.host_len as usize;
    let len = f.host_len as usize;
    if pattern == 0 || len == 0 {
        return false;
    }
    match rule.host_mode {
        HOST_EXACT => len == pattern && equal_at(&f.host, 0, &rule.host, pattern),
        HOST_SUFFIX => len >= pattern && equal_at(&f.host, len - pattern, &rule.host, pattern),
        HOST_PREFIX => len >= pattern && equal_at(&f.host, 0, &rule.host, pattern),
        HOST_TAIL => {
            let cut = f.host_cut as usize;
            cut >= pattern && cut <= len && equal_at(&f.host, cut - pattern, &rule.host, pattern)
        }
        _ => false,
    }
}

/// Whether `rule` matches what the reader extracted.
#[inline(always)]
pub fn rule_match(rule: &EdgeRule, f: &EdgeFields, flow: &EdgeFlow) -> u8 {
    if rule.kind != f.proto || f.proto == EDGE_PROTO_NONE {
        return MATCH_NO;
    }
    if flow.dst_port < rule.port_lo || flow.dst_port > rule.port_hi {
        return MATCH_NO;
    }
    if !in_network(
        rule.src_family,
        &rule.src_addr,
        rule.src_prefix,
        flow,
        &flow.src_addr,
    ) || !in_network(
        rule.dst_family,
        &rule.dst_addr,
        rule.dst_prefix,
        flow,
        &flow.dst_addr,
    ) {
        return MATCH_NO;
    }
    let method = rule.method_len as usize;
    if method != 0 {
        if method != f.method_len as usize {
            return MATCH_NO;
        }
        let mut k = 0usize;
        while k < EDGE_METHOD {
            if k >= method {
                break;
            }
            if lower(f.method[k & METHOD_MASK]) != rule.method[k & METHOD_MASK] {
                return MATCH_NO;
            }
            k += 1;
        }
    }
    let path = rule.path_len as usize;
    if path != 0
        && (f.path_total < path as u32
            || (f.path_len as usize) < path
            || !equal_at(&f.path, 0, &rule.path, path))
    {
        return MATCH_NO;
    }
    if rule.host_mode != HOST_ANY {
        match f.host_state {
            FIELD_KNOWN => {
                if !host_matches(rule, f) {
                    return MATCH_NO;
                }
            }
            FIELD_ABSENT => return MATCH_NO,
            _ => return MATCH_UNKNOWN,
        }
    }
    MATCH_YES
}

/// Walk one rule of the list into `out`. Returns `true` when the walk ends.
#[inline(always)]
pub fn scan_rule(rule: &EdgeRule, f: &EdgeFields, flow: &EdgeFlow, out: &mut EdgeOutcome) -> bool {
    match rule_match(rule, f, flow) {
        MATCH_YES => {
            out.rule_hash = rule.rule_hash;
            out.verdict = match rule.action {
                EDGE_ACTION_DENY => EDGE_VERDICT_REFUSED,
                EDGE_ACTION_LOG => EDGE_VERDICT_LOGGED,
                _ => EDGE_VERDICT_ALLOWED,
            };
            true
        }
        MATCH_UNKNOWN => {
            out.verdict = EDGE_VERDICT_UNREAD;
            out.reason = if f.reason == UNREAD_NONE {
                UNREAD_SEGMENTED
            } else {
                f.reason
            };
            true
        }
        _ => false,
    }
}

/// Set the outcome before the walk: a segment the reader could not read
/// as HTTP/1.x or TLS is unread whatever the rules.
#[inline(always)]
pub fn walk_start(w: &mut EdgeWork, count: u32) -> bool {
    w.outcome.count = if count > EDGE_MAX_RULES {
        EDGE_MAX_RULES
    } else {
        count
    };
    w.outcome.verdict = EDGE_VERDICT_NONE;
    w.outcome.reason = UNREAD_NONE;
    w.outcome.rule_hash = 0;
    if w.fields.proto == EDGE_PROTO_NONE {
        w.outcome.verdict = EDGE_VERDICT_UNREAD;
        w.outcome.reason = if w.fields.reason == UNREAD_NONE {
            UNREAD_NOT_HTTP1_TLS
        } else {
            w.fields.reason
        };
        return false;
    }
    true
}

/// Close the walk: no rule decided.
#[inline(always)]
pub fn walk_finish(w: &mut EdgeWork) {
    if w.outcome.verdict == EDGE_VERDICT_NONE {
        w.outcome.verdict = EDGE_VERDICT_UNMATCHED;
    }
}

/// Read `payload` and walk `rules` in user space, as the kernel does.
pub fn judge(w: &mut EdgeWork, payload: &[u8], flow: EdgeFlow, rules: &[EdgeRule]) -> EdgeOutcome {
    load(w, payload);
    read(w);
    w.flow = flow;
    if walk_start(w, rules.len() as u32) {
        let count = w.outcome.count as usize;
        let mut i = 0;
        while i < count {
            let (fields, flow, out) = (&w.fields, &w.flow, &mut w.outcome);
            if scan_rule(&rules[i], fields, flow, out) {
                break;
            }
            i += 1;
        }
    }
    walk_finish(w);
    w.outcome
}

/// Run the reader over the loaded bytes in user space.
pub fn read(w: &mut EdgeWork) {
    edge_start(w);
    let mut i = 0;
    while i < EDGE_STEPS {
        if edge_step(w) {
            break;
        }
        i += 1;
    }
    edge_finish(w);
}

#[cfg(feature = "userspace")]
unsafe impl aya::Pod for EdgeRule {}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_payload(payload: &[u8]) -> EdgeWork {
        let mut w = EdgeWork::new();
        load(&mut w, payload);
        read(&mut w);
        w
    }

    fn host(w: &EdgeWork) -> &[u8] {
        &w.fields.host[..w.fields.host_len as usize]
    }

    fn path(w: &EdgeWork) -> &[u8] {
        &w.fields.path[..w.fields.path_len as usize]
    }

    fn pattern(text: &[u8]) -> [u8; EDGE_FIELD] {
        let mut out = [0; EDGE_FIELD];
        out[..text.len()].copy_from_slice(text);
        out
    }

    fn http_rule(action: u8, method: &[u8], path: &[u8], mode: u8, host: &[u8]) -> EdgeRule {
        let mut r = EdgeRule::any(EDGE_PROTO_HTTP, action, 7);
        r.method[..method.len()].copy_from_slice(method);
        r.method_len = method.len() as u8;
        r.path = pattern(path);
        r.path_len = path.len() as u8;
        r.host_mode = mode;
        r.host = pattern(host);
        r.host_len = host.len() as u8;
        r
    }

    fn flow() -> EdgeFlow {
        EdgeFlow {
            src_addr: [0x0a00_0001, 0, 0, 0],
            dst_addr: [0x0a00_0002, 0, 0, 0],
            dst_port: 80,
            family: 4,
            _pad: 0,
        }
    }

    #[test]
    fn reads_method_path_and_host() {
        let w = read_payload(
            b"GET /admin/x HTTP/1.1\r\nUser-Agent: t\r\nHost:  Example.COM:8080 \r\n\r\n",
        );
        assert_eq!(w.fields.proto, EDGE_PROTO_HTTP);
        assert_eq!(&w.fields.method[..3], b"GET");
        assert_eq!(path(&w), b"/admin/x");
        assert_eq!(w.fields.host_state, FIELD_KNOWN);
        assert_eq!(host(&w), b"example.com:8080");
        assert_eq!(w.fields.host_cut, 11);
    }

    #[test]
    fn the_first_host_decides() {
        let w = read_payload(b"GET / HTTP/1.1\r\nhOsT: a.test\r\nHost: b.test\r\n\r\n");
        assert_eq!(host(&w), b"a.test");
    }

    #[test]
    fn a_head_without_host_reads_absent() {
        let w = read_payload(b"GET / HTTP/1.1\r\nAccept: */*\r\n\r\nHost: later\r\n");
        assert_eq!(w.fields.host_state, FIELD_ABSENT);
    }

    #[test]
    fn a_head_cut_before_its_end_leaves_the_host_unknown() {
        let w = read_payload(b"GET / HTTP/1.1\r\nAccept: */*\r\nHos");
        assert_eq!(w.fields.proto, EDGE_PROTO_HTTP);
        assert_eq!(w.fields.host_state, FIELD_UNKNOWN);
        assert_eq!(w.fields.reason, UNREAD_SEGMENTED);
        let w = read_payload(b"GET / HTTP/1.1\r\nHost: a.test\r");
        assert_eq!(w.fields.host_state, FIELD_UNKNOWN);
    }

    #[test]
    fn a_request_line_cut_is_not_read() {
        let w = read_payload(b"GET /very/long/path");
        assert_eq!(w.fields.proto, EDGE_PROTO_NONE);
        assert_eq!(w.fields.reason, UNREAD_SEGMENTED);
    }

    #[test]
    fn a_request_line_without_version_is_not_http() {
        let w = read_payload(b"GET /x\r\nHost: a\r\n\r\n");
        assert_eq!(w.fields.proto, EDGE_PROTO_NONE);
        assert_eq!(w.fields.reason, UNREAD_NOT_HTTP1_TLS);
    }

    #[test]
    fn names_that_only_start_like_host_are_skipped() {
        let w =
            read_payload(b"GET / HTTP/1.1\r\nHostname: no\r\nHost x: no\r\n Host\t: yes\r\n\r\n");
        assert_eq!(host(&w), b"yes");
    }

    #[test]
    fn an_smb_magic_after_the_method_is_not_http() {
        let w = read_payload(b"GET \xffSMB / HTTP/1.1\r\n\r\n");
        assert_eq!(w.fields.proto, EDGE_PROTO_NONE);
    }

    #[test]
    fn a_host_outside_ascii_or_too_long_is_unknown() {
        let w = read_payload("GET / HTTP/1.1\r\nHost: caf\u{e9}.test\r\n\r\n".as_bytes());
        assert_eq!(w.fields.reason, UNREAD_NON_ASCII);
        let long = [b'a'; 200];
        let mut req = b"GET / HTTP/1.1\r\nHost: ".to_vec();
        req.extend_from_slice(&long);
        req.extend_from_slice(b"\r\n\r\n");
        let w = read_payload(&req);
        assert_eq!(w.fields.reason, UNREAD_TOO_LONG);
    }

    #[test]
    fn rules_walk_in_order_and_stop_on_an_unknown_host() {
        let req = b"POST /Admin/run HTTP/1.1\r\nHost: api.example.com\r\n\r\n";
        let allow = http_rule(EDGE_ACTION_ALLOW, b"get", b"", HOST_ANY, b"");
        let deny = http_rule(
            EDGE_ACTION_DENY,
            b"post",
            b"/admin",
            HOST_SUFFIX,
            b".example.com",
        );
        let mut w = EdgeWork::new();
        let out = judge(&mut w, req, flow(), &[allow, deny]);
        assert_eq!(out.verdict, EDGE_VERDICT_REFUSED);

        let cut = b"POST /admin/run HTTP/1.1\r\nAccept: x\r\n";
        let out = judge(&mut w, cut, flow(), &[deny]);
        assert_eq!(out.verdict, EDGE_VERDICT_UNREAD);
        assert_eq!(out.reason, UNREAD_SEGMENTED);

        let get = b"GET /admin HTTP/1.1\r\n";
        let out = judge(&mut w, get, flow(), &[deny]);
        assert_eq!(out.verdict, EDGE_VERDICT_UNMATCHED);
    }

    #[test]
    fn host_modes_compare_as_compiled() {
        let req = b"GET / HTTP/1.1\r\nHost: www.example.com:8443\r\n\r\n";
        let mut w = EdgeWork::new();
        let cases: [(u8, &[u8], u8); 6] = [
            (HOST_EXACT, b"www.example.com:8443", EDGE_VERDICT_REFUSED),
            (HOST_EXACT, b"www.example.com", EDGE_VERDICT_UNMATCHED),
            (HOST_SUFFIX, b".example.com", EDGE_VERDICT_UNMATCHED),
            (HOST_TAIL, b"example.com", EDGE_VERDICT_REFUSED),
            (HOST_PREFIX, b"www.", EDGE_VERDICT_REFUSED),
            (HOST_TAIL, b"example.com:8443", EDGE_VERDICT_UNMATCHED),
        ];
        for (mode, host, verdict) in cases {
            let rule = http_rule(EDGE_ACTION_DENY, b"", b"", mode, host);
            assert_eq!(judge(&mut w, req, flow(), &[rule]).verdict, verdict);
        }
    }

    #[test]
    fn networks_compare_in_the_flow_family() {
        let req = b"GET / HTTP/1.1\r\n\r\n";
        let mut rule = http_rule(EDGE_ACTION_DENY, b"", b"", HOST_ANY, b"");
        rule.src_family = 4;
        rule.src_addr = [0x0a00_0000, 0, 0, 0];
        rule.src_prefix = 8;
        let mut w = EdgeWork::new();
        assert_eq!(
            judge(&mut w, req, flow(), &[rule]).verdict,
            EDGE_VERDICT_REFUSED
        );
        let mut v6 = flow();
        v6.family = 6;
        assert_eq!(
            judge(&mut w, req, v6, &[rule]).verdict,
            EDGE_VERDICT_UNMATCHED
        );
        rule.src_family = 6;
        rule.src_addr = [0x2001_0db8, 0x8000_0000, 0, 0];
        rule.src_prefix = 33;
        v6.src_addr = [0x2001_0db8, 0x8fff_0000, 0, 1];
        assert_eq!(
            judge(&mut w, req, v6, &[rule]).verdict,
            EDGE_VERDICT_REFUSED
        );
        v6.src_addr = [0x2001_0db8, 0x7fff_0000, 0, 1];
        assert_eq!(
            judge(&mut w, req, v6, &[rule]).verdict,
            EDGE_VERDICT_UNMATCHED
        );
    }

    fn client_hello(extensions: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut ext = Vec::new();
        for (kind, data) in extensions {
            ext.extend_from_slice(&kind.to_be_bytes());
            ext.extend_from_slice(&(data.len() as u16).to_be_bytes());
            ext.extend_from_slice(data);
        }
        let mut hs = vec![0x03, 0x03];
        hs.extend_from_slice(&[0x11; 32]);
        hs.push(0);
        hs.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        hs.extend_from_slice(&[0x01, 0x00]);
        hs.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        hs.extend_from_slice(&ext);
        let mut rec = vec![0x01];
        rec.extend_from_slice(&(hs.len() as u32).to_be_bytes()[1..]);
        rec.extend_from_slice(&hs);
        let mut out = vec![0x16, 0x03, 0x01];
        out.extend_from_slice(&(rec.len() as u16).to_be_bytes());
        out.extend_from_slice(&rec);
        out
    }

    fn sni(name: &[u8]) -> Vec<u8> {
        let mut entry = vec![0x00];
        entry.extend_from_slice(&(name.len() as u16).to_be_bytes());
        entry.extend_from_slice(name);
        let mut data = (entry.len() as u16).to_be_bytes().to_vec();
        data.extend_from_slice(&entry);
        data
    }

    #[test]
    fn reads_the_first_server_name() {
        let hello = client_hello(&[
            (0x000a, vec![0, 2, 0, 0x1d]),
            (0x0000, sni(b"Bad.Example")),
            (0x0000, sni(b"other.test")),
        ]);
        let w = read_payload(&hello);
        assert_eq!(w.fields.proto, EDGE_PROTO_TLS);
        assert_eq!(w.fields.host_state, FIELD_KNOWN);
        assert_eq!(host(&w), b"bad.example");
    }

    #[test]
    fn a_hello_without_server_name_reads_absent() {
        let w = read_payload(&client_hello(&[(0x000a, vec![0, 2, 0, 0x1d])]));
        assert_eq!(w.fields.host_state, FIELD_ABSENT);
    }

    #[test]
    fn a_hello_cut_before_its_server_name_is_unknown() {
        let hello = client_hello(&[(0x0015, vec![0; 300]), (0x0000, sni(b"x.test"))]);
        let w = read_payload(&hello[..200]);
        assert_eq!(w.fields.proto, EDGE_PROTO_TLS);
        assert_eq!(w.fields.host_state, FIELD_UNKNOWN);
        assert_eq!(w.fields.reason, UNREAD_SEGMENTED);
    }

    #[test]
    fn a_server_name_past_the_window_is_unknown() {
        let hello = client_hello(&[(0x0015, vec![0; 1100]), (0x0000, sni(b"x.test"))]);
        let w = read_payload(&hello);
        assert_eq!(w.fields.host_state, FIELD_UNKNOWN);
    }

    #[test]
    fn a_server_hello_or_other_record_is_not_read() {
        let mut hello = client_hello(&[]);
        hello[5] = 0x02;
        assert_eq!(read_payload(&hello).fields.proto, EDGE_PROTO_NONE);
        assert_eq!(
            read_payload(b"\x17\x03\x03\x00\x01x").fields.proto,
            EDGE_PROTO_NONE
        );
        assert_eq!(
            read_payload(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
                .fields
                .proto,
            EDGE_PROTO_NONE
        );
    }

    #[test]
    fn a_tls_rule_never_judges_http() {
        let mut rule = EdgeRule::any(EDGE_PROTO_TLS, EDGE_ACTION_DENY, 1);
        rule.host_mode = HOST_EXACT;
        rule.host = pattern(b"x.test");
        rule.host_len = 6;
        let mut w = EdgeWork::new();
        let out = judge(
            &mut w,
            b"GET / HTTP/1.1\r\nHost: x.test\r\n\r\n",
            flow(),
            &[rule],
        );
        assert_eq!(out.verdict, EDGE_VERDICT_UNMATCHED);
        let out = judge(
            &mut w,
            &client_hello(&[(0, sni(b"X.test"))]),
            flow(),
            &[rule],
        );
        assert_eq!(out.verdict, EDGE_VERDICT_REFUSED);
    }

    #[test]
    fn the_reader_never_reads_past_its_window_on_any_prefix() {
        let hello = client_hello(&[(0x0015, vec![0; 40]), (0x0000, sni(b"a.test"))]);
        let req = b"GET /p HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec();
        for whole in [hello, req] {
            for cut in 0..=whole.len() {
                let w = read_payload(&whole[..cut]);
                if w.fields.host_state == FIELD_KNOWN {
                    assert_eq!(host(&w), b"a.test", "cut at {cut}");
                }
            }
        }
    }
}
