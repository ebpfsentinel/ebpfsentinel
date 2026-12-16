//! At most one event a second per flow and verdict.
//!
//! A program emitting an event per dropped packet hands userspace one record
//! per packet of a flood, and userspace turns each into an audit entry and an
//! alert that its deduplication then throws away: the work is per packet,
//! the information per flow. The gate keeps the first event of a flow and
//! verdict, then one a second while the flow lasts. The packet counters are
//! not gated: they stay exact, and say how many packets each event stands
//! for.
//!
//! The map is per CPU, so a flow spread over several queues is reported once
//! a second per CPU, with no shared state between them.
//!
//! A flood whose every packet is a new flow (a source port or address that
//! changes per packet) gets nothing from a per-flow gate: each packet is the
//! first of its flow. A budget of [`EVENT_BUDGET_PER_SEC`] events a second
//! per CPU bounds it. Once spent, the gate answers no without touching the
//! map, so the flood also stops paying an LRU insert per packet; a flow
//! refused then is reported on its first packet of a later second. The
//! packet counters stay exact either way.

use aya_ebpf::{
    btf_maps::{LruPerCpuHashMap, PerCpuArray},
    helpers::bpf_ktime_get_boot_ns,
};

use crate::atomic::{NEST_SLOTS, nested};

/// Flows tracked per CPU.
pub const EVENT_GATE_ENTRIES: usize = 4096;

/// Shortest time between two events of one flow and verdict, and the length
/// of the window the budget counts in.
pub const EVENT_GATE_INTERVAL_NS: u64 = 1_000_000_000;

/// Events one CPU sends a second, whatever the number of flows behind them.
pub const EVENT_BUDGET_PER_SEC: u32 = 256;

/// A flow and the verdict reported for it.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct EventGateKey {
    pub src_addr: [u32; 4],
    pub dst_addr: [u32; 4],
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: u8,
    pub action: u8,
    pub _pad: [u8; 2],
    /// What else tells two reports of one flow apart: the rule that matched,
    /// the attack kind, the feed. Zero where the verdict says it all.
    pub detail: u32,
}

/// The key being checked and the time it is checked at, and this CPU's
/// budget. It lives in a per-CPU map rather than on the stack: the programs
/// calling the gate sit near the verifier's 512-byte stack limit. A caller
/// writes `key` and `now_ns` and leaves the budget fields to the gate.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct EventGateSlot {
    pub key: EventGateKey,
    pub now_ns: u64,
    /// When the current budget window opened.
    pub window_ns: u64,
    /// Events sent since then.
    pub spent: u32,
    pub _pad: u32,
}

/// The gate's map, one per program: the last time each flow was reported.
pub type EventGate = LruPerCpuHashMap<EventGateKey, u64, EVENT_GATE_ENTRIES>;

/// The per-CPU scratch slot the caller fills before asking the gate.
pub type EventGateScratch = PerCpuArray<EventGateSlot, 1>;

/// The scratch slots of a program that can be preempted, one per run a CPU
/// may hold at once (see [`crate::atomic::nested`]).
pub type NestedEventGateScratch = PerCpuArray<EventGateSlot, { NEST_SLOTS as usize }>;

/// Which slots of a [`NestedEventGateScratch`] runs on this CPU hold, one bit
/// each.
pub type EventGateDepth = PerCpuArray<u64, 1>;

/// Whether this CPU has spent its budget for the current window at `now`,
/// so the caller can skip building a key the gate would refuse anyway.
#[inline(always)]
#[must_use]
pub fn over_budget(slot: &EventGateSlot, now: u64) -> bool {
    now.wrapping_sub(slot.window_ns) < EVENT_GATE_INTERVAL_NS && slot.spent >= EVENT_BUDGET_PER_SEC
}

/// Whether the event the slot describes is due; records it when it is.
#[inline(always)]
pub fn event_due(gate: &EventGate, slot: &mut EventGateSlot) -> bool {
    if slot.now_ns.wrapping_sub(slot.window_ns) >= EVENT_GATE_INTERVAL_NS {
        slot.window_ns = slot.now_ns;
        slot.spent = 0;
    } else if slot.spent >= EVENT_BUDGET_PER_SEC {
        return false;
    }
    if let Some(last) = gate.get_ptr_mut(&slot.key) {
        // SAFETY: the pointer comes from a successful lookup in a per-CPU
        // map, so it addresses this CPU's slot, which nothing else writes
        // while this program runs on it.
        unsafe {
            if slot.now_ns.wrapping_sub(*last) < EVENT_GATE_INTERVAL_NS {
                return false;
            }
            *last = slot.now_ns;
        }
    } else {
        // A full map evicts its least recently used flow, so an insert only
        // fails on an allocation failure, and the event then goes out anyway.
        let _ = gate.insert(&slot.key, &slot.now_ns, 0);
    }
    slot.spent += 1;
    true
}

/// Whether an event for this flow, verdict and detail is due, the key
/// written into the program's scratch slot rather than built on the stack.
/// Without a slot (never, for a one-entry array) the event goes out.
///
/// For an XDP or tc program, which no other run interrupts on its CPU. A
/// program that can be preempted calls [`nested_flow_event_due`].
#[inline(always)]
#[allow(clippy::too_many_arguments)]
pub fn flow_event_due(
    gate: &EventGate,
    scratch: &EventGateScratch,
    src_addr: &[u32; 4],
    dst_addr: &[u32; 4],
    src_port: u16,
    dst_port: u16,
    protocol: u8,
    action: u8,
    detail: u32,
) -> bool {
    let Some(slot) = scratch.get_ptr_mut(0) else {
        return true;
    };
    // SAFETY: the pointer is this CPU's entry of a per-CPU array, which
    // nothing else writes while this program runs on it.
    unsafe {
        slot_due(
            gate, slot, src_addr, dst_addr, src_port, dst_port, protocol, action, detail,
        )
    }
}

/// [`flow_event_due`] for a program that can be preempted by another task
/// entering the same hook on the same CPU: each run fills a slot of its own.
/// A run past the last slot sends its event.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
pub fn nested_flow_event_due(
    gate: &EventGate,
    scratch: &NestedEventGateScratch,
    depth: &EventGateDepth,
    src_addr: &[u32; 4],
    dst_addr: &[u32; 4],
    src_port: u16,
    dst_port: u16,
    protocol: u8,
    action: u8,
    detail: u32,
) -> bool {
    let Some(depth) = depth.get_ptr_mut(0) else {
        return true;
    };
    let due = |level: u32| {
        let Some(slot) = scratch.get_ptr_mut(level) else {
            return true;
        };
        // SAFETY: the slot this run holds on this CPU, which no other run
        // writes until the level is given back.
        unsafe {
            slot_due(
                gate, slot, src_addr, dst_addr, src_port, dst_port, protocol, action, detail,
            )
        }
    };
    // SAFETY: `depth` is this CPU's slot word, written by `nested` alone.
    unsafe { nested(depth, true, due) }
}

/// Fill `slot` with the flow and the time, then ask the gate.
///
/// # Safety
/// `slot` is a scratch slot no other run writes until this returns.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
unsafe fn slot_due(
    gate: &EventGate,
    slot: *mut EventGateSlot,
    src_addr: &[u32; 4],
    dst_addr: &[u32; 4],
    src_port: u16,
    dst_port: u16,
    protocol: u8,
    action: u8,
    detail: u32,
) -> bool {
    // SAFETY: the caller hands a slot this run alone writes.
    unsafe {
        (*slot).key = EventGateKey {
            src_addr: *src_addr,
            dst_addr: *dst_addr,
            src_port,
            dst_port,
            protocol,
            action,
            _pad: [0; 2],
            detail,
        };
        (*slot).now_ns = bpf_ktime_get_boot_ns();
        event_due(gate, &mut *slot)
    }
}
