#![allow(unsafe_code)] // Required for eBPF RingBuf event parsing (read_unaligned)

use crate::ebpf::map_store::MapStore;
use crate::ebpf::ringbuf_observer::{DrainTrigger, RingBufObserver};
use aya::maps::{MapData, RingBuf};
use domain::common::agent_event::AgentEvent;
use ebpf_common::event::{
    EVENT_TYPE_L7, EVENT_TYPE_PACKET, L7_SEGMENT_LEN, L7Segment, PACKET_CAPTURE_LEN, PacketCapture,
    PacketEvent,
};
use std::pin::Pin;
use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc;
use tokio::time::{Duration, Instant, Sleep, sleep};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info};

/// Reads packet events from the eBPF EVENTS `RingBuf`.
///
/// Uses `AsyncFd` for epoll-based async notification and drains
/// all available events in batch (never one-at-a-time), both when the
/// kernel wakes it and on a [`DrainTick`] for records submitted
/// without a wakeup.
/// Events are sent to a bounded mpsc channel; on backpressure
/// events are dropped with a debug log.
pub struct EventReader {
    ring_buf: AsyncFd<RingBuf<MapData>>,
}

/// How often a reader drains its ring buffer without being woken, while
/// records are arriving.
///
/// The packet and DLP producers submit with `BPF_RB_NO_WAKEUP` until the
/// backlog crosses the wakeup threshold, so under a steady trickle the kernel
/// never wakes the reader at all. This interval is the bound on how long such
/// a record waits while the trickle lasts: at most ten milliseconds, against
/// one wakeup per record under a flood without it.
pub(crate) const DRAIN_INTERVAL: Duration = Duration::from_millis(10);

/// The longest a quiet reader waits between two drains.
///
/// Each pass that finds nothing doubles the wait up to this bound, and the
/// first record a pass or a wakeup finds brings it back to
/// [`DRAIN_INTERVAL`]. A host with no traffic for a program then costs its
/// reader ten wakeups a second rather than a hundred; the price is the first
/// record after a quiet spell, which may wait this long when it does not
/// reach the wakeup threshold.
pub(crate) const IDLE_DRAIN_INTERVAL: Duration = Duration::from_millis(100);

/// The periodic drain every batched reader runs beside its wakeup.
///
/// Not an `Interval`: the period follows what the last pass found, and a
/// reader that fell behind drains everything on its next pass, so no missed
/// tick is ever caught up.
pub(crate) struct DrainTick {
    every: Duration,
    sleep: Pin<Box<Sleep>>,
}

impl DrainTick {
    /// Wait until the next periodic drain is due.
    pub(crate) async fn tick(&mut self) {
        self.sleep.as_mut().await;
    }

    /// Record what a pass drained, periodic or woken, and set the next one.
    pub(crate) fn after(&mut self, drained: usize) {
        self.every = next_drain_interval(self.every, drained);
        self.sleep.as_mut().reset(Instant::now() + self.every);
    }
}

/// The wait before the next pass, given the last one and what it drained.
fn next_drain_interval(last: Duration, drained: usize) -> Duration {
    if drained > 0 {
        DRAIN_INTERVAL
    } else {
        (last * 2).min(IDLE_DRAIN_INTERVAL)
    }
}

/// A drain schedule starting at [`DRAIN_INTERVAL`].
pub(crate) fn drain_tick() -> DrainTick {
    DrainTick {
        every: DRAIN_INTERVAL,
        sleep: Box::pin(sleep(DRAIN_INTERVAL)),
    }
}

/// Build an epoll-ready ring-buffer reader from a raw ring-buffer map fd.
///
/// Used by the rootless (warden-client) deployment: the warden holds the loaded
/// program's ring-buffer map and hands its fd to the agent over `SCM_RIGHTS`. The
/// returned [`OwnedFd`] refers to the same kernel ring buffer the in-kernel
/// programs write to, so the agent drains it with `mmap`+`poll` and issues no
/// `bpf()` of its own. `aya`'s [`MapData::from_fd`] adopts the fd and
/// [`RingBuf::try_from`] wraps it exactly as the in-process loader would.
pub(crate) fn ringbuf_from_fd(
    fd: std::os::fd::OwnedFd,
) -> Result<AsyncFd<RingBuf<MapData>>, anyhow::Error> {
    let data = MapData::from_fd(fd)?;
    let ring_buf = RingBuf::try_from(aya::maps::Map::RingBuf(data))?;
    Ok(watch_ringbuf(ring_buf)?)
}

/// Register a ring buffer with the reactor, readable only.
///
/// Every reader goes through here so the one obligation tokio puts on the
/// caller is argued once: the fd being watched must stay open, and stay the
/// same file, for as long as the reactor holds it.
pub(crate) fn watch_ringbuf(
    ring_buf: RingBuf<MapData>,
) -> std::io::Result<AsyncFd<RingBuf<MapData>>> {
    // SAFETY: the `RingBuf` owns its map fd through `MapData` and is moved into
    // the `AsyncFd`, which deregisters before dropping it. Nothing else holds
    // that fd, and `RingBuf` exposes no way to close or replace it, so the
    // registered descriptor stays valid for the whole registration.
    Ok(unsafe { AsyncFd::register_with_interest(ring_buf, tokio::io::Interest::READABLE) }?)
}

/// The ring tc-ids hands captured L7 payloads and whole packets up on, apart
/// from `EVENTS`, which carries its alerts. Its records have the layout of
/// `EVENTS` records, so the same reader drains both.
pub const CAPTURE_EVENTS_MAP: &str = "CAPTURE_EVENTS";

impl EventReader {
    /// Create a new `EventReader` by taking ownership of the EVENTS map.
    pub fn new(ebpf: &mut dyn MapStore) -> Result<Self, anyhow::Error> {
        Self::from_map(ebpf, "EVENTS")
    }

    /// Create an `EventReader` over the ring named `name`, taking ownership
    /// of it: a program with more than one ring of `PacketEvent` records
    /// gets one reader per ring.
    pub fn from_map(ebpf: &mut dyn MapStore, name: &str) -> Result<Self, anyhow::Error> {
        let map = ebpf
            .take_map(name)
            .ok_or_else(|| anyhow::anyhow!("map '{name}' not found in eBPF object"))?;
        let ring_buf = RingBuf::try_from(map)?;
        let async_fd = watch_ringbuf(ring_buf)?;
        info!("{name} RingBuf reader initialized");
        Ok(Self { ring_buf: async_fd })
    }

    /// Create an `EventReader` from a ring-buffer map fd received from the warden
    /// (rootless deployment), rather than from an in-process loader's map.
    pub fn from_ringbuf_fd(fd: std::os::fd::OwnedFd) -> Result<Self, anyhow::Error> {
        let ring_buf = ringbuf_from_fd(fd)?;
        info!("EVENTS RingBuf reader initialized from warden fd");
        Ok(Self { ring_buf })
    }

    /// Run the event reader loop, sending parsed events to `tx`.
    ///
    /// This is a long-running async task. It exits when the `RingBuf`
    /// encounters an unrecoverable error, the `cancel` token is triggered,
    /// or the runtime shuts down.
    ///
    /// `observer` accounts for what this loop drains and for what it throws
    /// away on a full channel, so a discarded record is a number rather than a
    /// debug line nobody reads.
    pub async fn run(
        self,
        tx: mpsc::Sender<AgentEvent>,
        cancel: CancellationToken,
        observer: RingBufObserver,
    ) {
        let mut async_fd = self.ring_buf;
        let mut tick = drain_tick();

        loop {
            tokio::select! {
                () = cancel.cancelled() => {
                    info!("event reader cancelled");
                    break;
                }
                result = async_fd.readable_mut() => {
                    match result {
                        Ok(mut guard) => {
                            let drained = drain(guard.get_inner_mut(), &tx, &observer);
                            guard.clear_ready();
                            observer.drain_pass(DrainTrigger::Wakeup, drained);
                            tick.after(drained);
                        }
                        Err(e) => {
                            error!("RingBuf readable error: {e}");
                            break;
                        }
                    }
                }
                () = tick.tick() => {
                    // Records the producer committed without waking us,
                    // because the backlog never reached the threshold.
                    let drained = drain(async_fd.get_mut(), &tx, &observer);
                    observer.drain_pass(DrainTrigger::Tick, drained);
                    tick.after(drained);
                }
            }
        }
    }
}

/// Drain every record currently in `rb`, returning how many were read.
///
/// One clock read for the whole batch, not one per record: the loop is tight
/// enough that a per-record syscall would cost more than the measurement is
/// worth.
fn drain(
    rb: &mut RingBuf<MapData>,
    tx: &mpsc::Sender<AgentEvent>,
    observer: &RingBufObserver,
) -> usize {
    let now_ns = observer.now_ns();
    let mut drained = 0usize;
    while let Some(item) = rb.next() {
        drained += 1;
        if let Some(mut agent_event) = decode_event(&item) {
            observer.accept(now_ns, &mut agent_event);
            // Backpressure: drop on full channel
            if tx.try_send(agent_event).is_err() {
                observer.dropped("channel_full");
                debug!("event channel full, dropping event");
            }
        } else {
            // A record the kernel committed and userspace could not read.
            // Counted, because a silent decode failure is indistinguishable
            // from an event that never happened.
            observer.dropped("decode_failed");
        }
    }
    drained
}

/// Decode one `RingBuf` record into an [`AgentEvent`].
///
/// Returns `None` when the record is too short to hold a [`PacketEvent`].
/// An L7 record carries an [`L7Segment`] after the header, then the
/// payload. The kernel reserves a fixed-size payload buffer (512 or 2048 B)
/// but only fills `header.rule_id` bytes via `bpf_skb_load_bytes`; the
/// remaining bytes are uninitialised kernel memory. The payload is trimmed
/// to that captured length so downstream parsers never read - nor leak -
/// the stale tail.
fn decode_event(bytes: &[u8]) -> Option<AgentEvent> {
    let header_len = std::mem::size_of::<PacketEvent>();
    if bytes.len() < header_len {
        return None;
    }
    // SAFETY: PacketEvent is #[repr(C)] with a known layout the kernel
    // writes verbatim. The length is checked above; read_unaligned copes
    // with any alignment.
    let event = unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<PacketEvent>()) };

    if event.event_type == EVENT_TYPE_L7 && bytes.len() > header_len + L7_SEGMENT_LEN {
        // SAFETY: L7Segment is #[repr(C)] with two u32 fields the kernel
        // writes verbatim; the length is checked above.
        let segment =
            unsafe { std::ptr::read_unaligned(bytes[header_len..].as_ptr().cast::<L7Segment>()) };
        let raw = &bytes[header_len + L7_SEGMENT_LEN..];
        let real_len = (event.rule_id as usize).min(raw.len());
        Some(AgentEvent::L7 {
            header: event,
            segment: Some(segment),
            payload: raw[..real_len].to_vec(),
        })
    } else if event.event_type == EVENT_TYPE_PACKET {
        // A packet record shorter than its capture lengths is no packet: it
        // is dropped rather than read as a bare L4 event of another kind.
        if bytes.len() <= header_len + PACKET_CAPTURE_LEN {
            return None;
        }
        // SAFETY: PacketCapture is #[repr(C)] with two u32 fields the kernel
        // writes verbatim; the length is checked above.
        let capture = unsafe {
            std::ptr::read_unaligned(bytes[header_len..].as_ptr().cast::<PacketCapture>())
        };
        let raw = &bytes[header_len + PACKET_CAPTURE_LEN..];
        let real_len = (event.rule_id as usize).min(raw.len());
        Some(AgentEvent::Packet {
            header: event,
            capture,
            bytes: raw[..real_len].to_vec(),
        })
    } else {
        Some(AgentEvent::L4(event))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_quiet_reader_backs_off_to_the_idle_bound_and_a_record_brings_it_back() {
        let mut every = DRAIN_INTERVAL;
        let mut seen = Vec::new();
        for _ in 0..6 {
            every = next_drain_interval(every, 0);
            seen.push(every.as_millis());
        }
        assert_eq!(seen, [20, 40, 80, 100, 100, 100]);
        assert_eq!(next_drain_interval(every, 1), DRAIN_INTERVAL);
    }

    #[test]
    fn a_ring_the_object_lacks_is_named_in_the_error() {
        let mut maps = crate::ebpf::map_store::TokenMaps::default();
        let e = EventReader::from_map(&mut maps, CAPTURE_EVENTS_MAP)
            .err()
            .expect("an empty store holds no ring");
        assert!(e.to_string().contains("CAPTURE_EVENTS"), "{e}");
        let e = EventReader::new(&mut maps)
            .err()
            .expect("an empty store holds no ring");
        assert!(e.to_string().contains("'EVENTS'"), "{e}");
    }

    #[test]
    fn packet_event_byte_parsing() {
        // Construct known bytes matching the 104-byte PacketEvent layout
        // (80 bytes + rss_hash u32 + rss_hash_type u32 + rx_hw_timestamp_ns u64
        // + pkt_len u32 + tail padding u32).
        let mut bytes = [0u8; 104];

        // timestamp_ns at offset 0 (u64 LE)
        let ts: u64 = 1_000_000_000;
        bytes[0..8].copy_from_slice(&ts.to_ne_bytes());

        // src_addr at offset 8 ([u32; 4] = 16 bytes)
        let src_ip: u32 = 0xC0A8_0001; // 192.168.0.1
        bytes[8..12].copy_from_slice(&src_ip.to_ne_bytes());
        // src_addr[1..3] remain zero (IPv4)

        // dst_addr at offset 24 ([u32; 4] = 16 bytes)
        let dst_ip: u32 = 0x0A00_0001; // 10.0.0.1
        bytes[24..28].copy_from_slice(&dst_ip.to_ne_bytes());
        // dst_addr[1..3] remain zero (IPv4)

        // src_port at offset 40 (u16)
        let src_port: u16 = 12345;
        bytes[40..42].copy_from_slice(&src_port.to_ne_bytes());

        // dst_port at offset 42 (u16)
        let dst_port: u16 = 80;
        bytes[42..44].copy_from_slice(&dst_port.to_ne_bytes());

        // protocol at offset 44 (u8)
        bytes[44] = 6; // TCP

        // event_type at offset 45 (u8)
        bytes[45] = 0; // FIREWALL

        // action at offset 46 (u8)
        bytes[46] = 1; // DROP

        // flags at offset 47 (u8)
        bytes[47] = 0;

        // rule_id at offset 48 (u32)
        let rule_id: u32 = 42;
        bytes[48..52].copy_from_slice(&rule_id.to_ne_bytes());

        // vlan_id at offset 52 (u16)
        bytes[52..54].copy_from_slice(&0u16.to_ne_bytes());

        // cpu_id at offset 54 (u16)
        let cpu_id: u16 = 3;
        bytes[54..56].copy_from_slice(&cpu_id.to_ne_bytes());

        // socket_cookie at offset 56 (u64)
        let cookie: u64 = 0xDEAD_BEEF_CAFE_BABE;
        bytes[56..64].copy_from_slice(&cookie.to_ne_bytes());

        // cgroup_id at offset 64 (u64)
        let cgroup_id: u64 = 0x1234_5678_9ABC_DEF0;
        bytes[64..72].copy_from_slice(&cgroup_id.to_ne_bytes());

        // cgroup1_id at offset 72 (u64)
        let cgroup1_id: u64 = 0xABCD_EF01_2345_6789;
        bytes[72..80].copy_from_slice(&cgroup1_id.to_ne_bytes());

        // rss_hash at offset 80 (u32)
        let rss_hash: u32 = 0xDEAD_BEEF;
        bytes[80..84].copy_from_slice(&rss_hash.to_ne_bytes());

        // rss_hash_type at offset 84 (u32) - L3_IPV4 | L4 | L4_TCP
        let rss_type: u32 = 1 | 8 | 16;
        bytes[84..88].copy_from_slice(&rss_type.to_ne_bytes());

        // rx_hw_timestamp_ns at offset 88 (u64)
        let hw_ts: u64 = 1_700_000_000_123_456_789;
        bytes[88..96].copy_from_slice(&hw_ts.to_ne_bytes());

        // pkt_len at offset 96 (u32)
        let pkt_len: u32 = 1514;
        bytes[96..100].copy_from_slice(&pkt_len.to_ne_bytes());

        // Parse the event
        let event: PacketEvent =
            // SAFETY: the length was checked against `size_of::<PacketEvent>()` above, the type
            // is `#[repr(C)]` integers only so every bit pattern is a value, and
            // `read_unaligned` asks nothing of the buffer's alignment.
            unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<PacketEvent>()) };

        assert_eq!(event.timestamp_ns, 1_000_000_000);
        assert_eq!(event.src_ip(), 0xC0A8_0001);
        assert_eq!(event.dst_ip(), 0x0A00_0001);
        assert_eq!(event.src_port, 12345);
        assert_eq!(event.dst_port, 80);
        assert_eq!(event.protocol, 6);
        assert_eq!(event.event_type, 0);
        assert_eq!(event.action, 1);
        assert_eq!(event.rule_id, 42);
        assert_eq!(event.vlan_id, 0);
        assert_eq!(event.socket_cookie, 0xDEAD_BEEF_CAFE_BABE);
        assert_eq!(event.cgroup_id, 0x1234_5678_9ABC_DEF0);
        assert_eq!(event.cgroup1_id, 0xABCD_EF01_2345_6789);
        assert_eq!(event.rss_hash, 0xDEAD_BEEF);
        assert_eq!(event.rss_hash_type, rss_type);
        assert_eq!(event.rx_hw_timestamp_ns, 1_700_000_000_123_456_789);
        assert_eq!(event.pkt_len, 1514);
        assert!(event.has_hw_rss_hash());
        assert!(event.has_hw_timestamp());
    }

    #[test]
    fn packet_event_size_is_104_bytes() {
        // 80-byte layout grew to 96 when the rss_hash + rss_hash_type
        // + rx_hw_timestamp_ns fields were appended for the
        // bpf_xdp_metadata_rx_hash / _rx_timestamp kfuncs, then to 104
        // when the packet's length on the wire was added.
        assert_eq!(std::mem::size_of::<PacketEvent>(), 104);
    }

    #[test]
    fn short_bytes_rejected() {
        // Verify that our length check would reject short data
        let short_bytes = [0u8; 16];
        assert!(short_bytes.len() < std::mem::size_of::<PacketEvent>());
        assert!(decode_event(&short_bytes).is_none());
    }

    #[test]
    fn l7_payload_trimmed_to_captured_length() {
        let header_len = std::mem::size_of::<PacketEvent>();
        let real = [0x16u8, 0x03, 0x01, 0x00, 0x05];
        let mut bytes = vec![0u8; header_len];
        bytes[45] = EVENT_TYPE_L7; // event_type
        bytes[48..52].copy_from_slice(&(real.len() as u32).to_ne_bytes()); // rule_id = captured len
        bytes.extend_from_slice(&0x0102_0304u32.to_ne_bytes()); // tcp_seq
        bytes.extend_from_slice(&700u32.to_ne_bytes()); // wire_len
        bytes.extend_from_slice(&real);
        // Fixed small-tier buffer tail (512 B) of uninitialised garbage.
        bytes.extend_from_slice(&[0xFFu8; 512 - 5]);

        match decode_event(&bytes) {
            Some(AgentEvent::L7 {
                payload, segment, ..
            }) => {
                assert_eq!(
                    segment,
                    Some(L7Segment {
                        tcp_seq: 0x0102_0304,
                        wire_len: 700
                    })
                );
                assert_eq!(payload.len(), real.len(), "must trim to captured length");
                assert_eq!(payload, real, "must not leak the stale tail");
            }
            _ => panic!("expected an L7 event"),
        }
    }

    #[test]
    fn a_packet_record_carries_its_capture_and_is_trimmed_to_what_was_copied() {
        let header_len = std::mem::size_of::<PacketEvent>();
        let packet = [0x45u8, 0, 0, 28, 0, 1, 0, 0, 64, 1];
        let mut bytes = vec![0u8; header_len];
        bytes[45] = EVENT_TYPE_PACKET;
        bytes[48..52].copy_from_slice(&(packet.len() as u32).to_ne_bytes());
        bytes.extend_from_slice(&3000u32.to_ne_bytes()); // wire_len
        bytes.extend_from_slice(&0u32.to_ne_bytes());
        bytes.extend_from_slice(&packet);
        bytes.extend_from_slice(&[0xEEu8; 256 - 10]);

        match decode_event(&bytes) {
            Some(AgentEvent::Packet { capture, bytes, .. }) => {
                assert_eq!(capture.wire_len, 3000);
                assert_eq!(bytes, packet, "trimmed, the ring's stale tail left out");
            }
            other => panic!("expected a packet event, got {other:?}"),
        }
    }

    #[test]
    fn a_packet_record_without_its_capture_lengths_is_dropped() {
        let mut bytes = vec![0u8; std::mem::size_of::<PacketEvent>() + PACKET_CAPTURE_LEN];
        bytes[45] = EVENT_TYPE_PACKET;
        assert!(decode_event(&bytes).is_none());
    }

    #[test]
    fn l7_payload_len_clamped_to_available() {
        // A captured length larger than the buffer must clamp, not panic.
        let header_len = std::mem::size_of::<PacketEvent>();
        let mut bytes = vec![0u8; header_len];
        bytes[45] = EVENT_TYPE_L7;
        bytes[48..52].copy_from_slice(&9999u32.to_ne_bytes());
        bytes.extend_from_slice(&[0u8; L7_SEGMENT_LEN]);
        bytes.extend_from_slice(&[0xABu8; 10]);

        match decode_event(&bytes) {
            Some(AgentEvent::L7 { payload, .. }) => assert_eq!(payload.len(), 10),
            _ => panic!("expected an L7 event"),
        }
    }
}
