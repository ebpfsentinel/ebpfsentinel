//! XDP-specific helpers: bounds-checked pointer access and IPv6 extension
//! header skipping for [`aya_ebpf::programs::XdpContext`].

use aya_ebpf::helpers::generated::bpf_xdp_get_buff_len;
use aya_ebpf::programs::XdpContext;
use core::mem;
use ebpf_common::ipv6::{Ipv6Chain, walk_ipv6_chain, walk_ipv6_ext_headers};

use crate::kfuncs::xdp_pull_data;

/// Bounds-checked read-only pointer access for XDP programs.
///
/// Returns a pointer to a `T` at `offset` bytes into the packet, or
/// `Err(())` when `[offset, offset + size_of::<T>())` falls outside the
/// `[data, data_end)` window.
///
/// # Safety
/// `ctx` must be a live `XdpContext` for the current program invocation.
/// The returned pointer is valid only until the packet is modified by a
/// helper that adjusts its head/tail, and must not be dereferenced
/// beyond `size_of::<T>()` bytes.
// `()` error follows the established aya eBPF bounds-check idiom; a richer
// error type would bloat every call site across the no_std programs for no
// added signal (callers only branch on Ok/Err).
#[allow(clippy::result_unit_err)]
#[inline(always)]
pub unsafe fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*const T, ()> {
    let start = ctx.data();
    let len = mem::size_of::<T>();
    let end = ctx.data_end();
    let ptr = start + offset;
    if ptr + len > end {
        return Err(());
    }
    Ok(ptr as *const T)
}

/// Bounds-checked mutable pointer access for XDP programs.
///
/// Returns a mutable pointer to a `T` at `offset` bytes into the packet,
/// or `Err(())` when `[offset, offset + size_of::<T>())` falls outside
/// the `[data, data_end)` window.
///
/// # Safety
/// `ctx` must be a live `XdpContext` for the current program invocation.
/// The returned pointer is valid only until the packet is modified by a
/// helper that adjusts its head/tail, and must not be dereferenced
/// beyond `size_of::<T>()` bytes.
// `()` error follows the established aya eBPF bounds-check idiom; a richer
// error type would bloat every call site across the no_std programs for no
// added signal (callers only branch on Ok/Err).
#[allow(clippy::result_unit_err)]
#[inline(always)]
pub unsafe fn ptr_at_mut<T>(ctx: &XdpContext, offset: usize) -> Result<*mut T, ()> {
    let start = ctx.data();
    let len = mem::size_of::<T>();
    let end = ctx.data_end();
    let ptr = start + offset;
    if ptr + len > end {
        return Err(());
    }
    Ok(ptr as *mut T)
}

/// Skip IPv6 extension headers, returning the final `next_header` (protocol)
/// and the byte offset after the last extension header.
///
/// The walk itself is [`ebpf_common::ipv6::walk_ipv6_ext_headers`], which is in
/// the workspace and therefore under test; this is the XDP half of handing it
/// the packet window.
#[inline(always)]
pub fn skip_ipv6_ext_headers(
    ctx: &XdpContext,
    start_offset: usize,
    next_hdr: u8,
) -> Option<(u8, usize)> {
    // SAFETY: `data()..data_end()` is the readable packet window the kernel
    // handed this program invocation.
    unsafe { walk_ipv6_ext_headers(ctx.data(), ctx.data_end(), start_offset, next_hdr) }
}

/// The whole length of the frame, every buffer of it counted.
///
/// `data_end - data` is only the first buffer of a frame larger than one;
/// a rewrite that sizes the frame with `bpf_xdp_adjust_tail` reads this so
/// the trailing buffers are released along with the bytes it cuts.
#[inline(always)]
#[must_use]
pub fn frame_len(ctx: &XdpContext) -> usize {
    // SAFETY: `ctx.ctx` is the live context of this invocation; the helper
    // only reads the buffer lengths.
    let total = unsafe { bpf_xdp_get_buff_len(ctx.ctx) };
    total as usize
}

/// How much of a frame larger than one buffer a pull brings into its first
/// buffer: an Ethernet header, two VLAN tags, an IPv6 header with a run of
/// extension headers and a TCP header with its options all fit.
pub const XDP_PULL_LEN: u32 = 256;

/// Bring the head of a frame larger than one buffer into its first buffer.
///
/// A jumbo frame or a hardware GRO aggregate reaches XDP as several buffers,
/// and only the first is readable through `data..data_end`. When the headers
/// a parse needs fall past it, the parse fails although the frame is whole.
/// This moves the first [`XDP_PULL_LEN`] bytes (or the whole frame, if
/// smaller) into the first buffer so the parse can run again.
///
/// Returns `true` only when bytes were moved: a frame already holding that
/// much in its first buffer, a single-buffer frame, a host whose verifier
/// refused the kfunc (the loader rewrites the call to fail) and a first
/// buffer without the room all return `false`, and the frame is left as it
/// was.
///
/// # Safety
/// `ctx_raw` must be the trusted `xdp_md*` the program was entered with,
/// passed by value from the entry frame. Every packet pointer taken before
/// the call is invalid after it.
#[inline(always)]
pub unsafe fn pull_past_first_buffer(ctx_raw: *mut core::ffi::c_void) -> bool {
    let ctx = XdpContext::new(ctx_raw.cast());
    let linear = (ctx.data_end() - ctx.data()) as u64;
    if linear >= u64::from(XDP_PULL_LEN) {
        return false;
    }
    // SAFETY: `ctx_raw` is the live context of this invocation.
    let total = unsafe { bpf_xdp_get_buff_len(ctx_raw.cast()) };
    if total <= linear {
        return false;
    }
    let len = if total < u64::from(XDP_PULL_LEN) {
        total as u32
    } else {
        XDP_PULL_LEN
    };
    // SAFETY: the trusted context is passed straight through; the caller
    // takes every packet pointer again after the call.
    let pulled = unsafe { xdp_pull_data(ctx_raw, len) } == 0;
    // SAFETY: an empty clobber, so `data`/`data_end` are read again below
    // the call rather than reused from above it.
    unsafe { crate::barrier() };
    pulled
}

/// Walk the IPv6 extension headers and say which fragment the packet is, with
/// its identification: [`ebpf_common::ipv6::walk_ipv6_chain`] over this
/// context's packet window. A later fragment stops the walk on its Fragment
/// header, so nothing past it is read as a transport header.
#[inline(always)]
pub fn ipv6_chain(ctx: &XdpContext, start_offset: usize, next_hdr: u8) -> Option<Ipv6Chain> {
    // SAFETY: `data()..data_end()` is the readable packet window the kernel
    // handed this program invocation.
    unsafe { walk_ipv6_chain(ctx.data(), ctx.data_end(), start_offset, next_hdr) }
}

/// What a walk declared by [`ipv6_walk_fn!`] returns when the extension
/// headers cannot be walked.
pub const IPV6_WALK_FAILED: u64 = u64::MAX;

/// The furthest the extension headers can start: past the Ethernet header, a
/// few VLAN tags and the fixed IPv6 header. A walk verified on its own knows
/// nothing of its caller and is told again.
pub const IPV6_WALK_START_LIMIT: u32 = 128;

/// Every transport offset fits under it: the walk refuses a chain ending past
/// [`ebpf_common::ipv6::IPV6_EXT_MAX_OFFSET`], and an IPv4 header is at most
/// 60 bytes. Applied as a mask to an offset the verifier no longer bounds; a
/// mask is one the compiler cannot move away from the value it bounds, as it
/// may a comparison.
pub const L4_OFFSET_MASK: usize = 0x3FF;

/// [`ipv6_chain`] from a raw context, packed into one word: the transport
/// protocol in bits 0 to 7, the fragment kind in 8 to 15, the transport
/// offset in 16 to 31 and the fragment identification in 32 to 63. The body
/// of the global function [`ipv6_walk_fn!`] declares.
#[inline(always)]
#[must_use]
pub fn ipv6_chain_packed(ctx: *mut aya_ebpf::bindings::xdp_md, start: u32, next_hdr: u32) -> u64 {
    if start > IPV6_WALK_START_LIMIT {
        return IPV6_WALK_FAILED;
    }
    let ctx_owned = XdpContext::new(ctx);
    match ipv6_chain(&ctx_owned, start as usize, next_hdr as u8) {
        Some(chain) => {
            u64::from(chain.proto)
                | (u64::from(chain.frag) << 8)
                | ((chain.l4_off as u64 & 0xFFFF) << 16)
                | (u64::from(chain.frag_id) << 32)
        }
        None => IPV6_WALK_FAILED,
    }
}

/// The chain a word from [`ipv6_chain_packed`] carries, its transport offset
/// bounded by [`L4_OFFSET_MASK`].
#[inline(always)]
#[must_use]
pub fn ipv6_chain_unpack(walked: u64) -> Option<Ipv6Chain> {
    if walked == IPV6_WALK_FAILED {
        return None;
    }
    Some(Ipv6Chain {
        proto: walked as u8,
        frag: (walked >> 8) as u8,
        l4_off: (walked >> 16) as usize & L4_OFFSET_MASK,
        frag_id: (walked >> 32) as u32,
    })
}

/// Declare `fn $name(ctx, start, next_hdr) -> u64`, a global function walking
/// the IPv6 extension headers ([`ipv6_chain_packed`]). The verifier checks a
/// global function once, on its own, and hands its caller an unknown value:
/// the rest of the IPv6 path is then walked once, rather than once per chain
/// of headers the walk could end on, which costs a program several times its
/// verification budget. Read the answer with [`ipv6_chain_unpack`].
#[macro_export]
macro_rules! ipv6_walk_fn {
    ($name:ident) => {
        /// Walk the IPv6 extension headers, verified once on its own: see
        /// `ebpf_helpers::ipv6_walk_fn`.
        #[unsafe(no_mangle)]
        #[inline(never)]
        extern "C" fn $name(
            ctx: *mut aya_ebpf::bindings::xdp_md,
            start: u32,
            next_hdr: u32,
        ) -> u64 {
            $crate::xdp::ipv6_chain_packed(ctx, start, next_hdr)
        }
    };
}

/// The IPv4 flags and fragment offset word of the header at `l3`, in host
/// order: what [`ebpf_common::frag::ipv4_fragment`] classifies.
#[allow(clippy::result_unit_err)]
#[inline(always)]
pub fn ipv4_flags_offset(ctx: &XdpContext, l3: usize) -> Result<u16, ()> {
    // SAFETY: bounds-checked against the packet window.
    let word: *const [u8; 2] = unsafe { ptr_at(ctx, l3 + 6)? };
    Ok(u16::from_be_bytes(unsafe { *word }))
}
