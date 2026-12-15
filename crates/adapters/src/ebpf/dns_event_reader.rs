#![allow(unsafe_code)] // Required for eBPF RingBuf event parsing (read_unaligned)

use crate::ebpf::event_reader::watch_ringbuf;
use crate::ebpf::map_store::MapStore;
use crate::ebpf::ringbuf_observer::{DrainTrigger, RingBufObserver};
use aya::maps::{Array, MapData, RingBuf};
use domain::common::agent_event::AgentEvent;
use ebpf_common::dns::DnsEvent;
use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info};

/// Tell tc-dns that it stands on both sides of every interface, so a response
/// is flagged only when it answers a query it saw leave.
///
/// # Errors
///
/// The object carries no `DNS_QUERY_GATE` map, or the write was refused.
pub fn require_seen_queries(ebpf: &mut dyn MapStore) -> anyhow::Result<()> {
    let gate = ebpf
        .take_map("DNS_QUERY_GATE")
        .ok_or_else(|| anyhow::anyhow!("map 'DNS_QUERY_GATE' not found"))?;
    let mut gate: Array<MapData, u32> = Array::try_from(gate)?;
    gate.set(0, &1, 0)?;
    Ok(())
}

/// Reads DNS events from the eBPF `DNS_EVENTS` `RingBuf`.
///
/// Uses `AsyncFd` for epoll-based async notification, and only that: the
/// tc-dns producer keeps the kernel's default wakeup, because a DNS answer
/// has to reach the domain cache before the connection it resolved for, so
/// there is no periodic drain here. DNS events
/// consist of a 64-byte `DnsEvent` header followed by a variable-length
/// DNS payload (up to 512 bytes).
pub struct DnsEventReader {
    ring_buf: AsyncFd<RingBuf<MapData>>,
}

impl DnsEventReader {
    /// Create a new `DnsEventReader` by taking ownership of the `DNS_EVENTS` map.
    pub fn new(ebpf: &mut dyn MapStore) -> Result<Self, anyhow::Error> {
        let map = ebpf
            .take_map("DNS_EVENTS")
            .ok_or_else(|| anyhow::anyhow!("map 'DNS_EVENTS' not found in eBPF object"))?;
        let ring_buf = RingBuf::try_from(map)?;
        let async_fd = watch_ringbuf(ring_buf)?;
        info!("DNS_EVENTS RingBuf reader initialized");
        Ok(Self { ring_buf: async_fd })
    }

    /// Create a `DnsEventReader` from a ring-buffer map fd received from the
    /// warden (rootless deployment), rather than from an in-process loader's map.
    pub fn from_ringbuf_fd(fd: std::os::fd::OwnedFd) -> Result<Self, anyhow::Error> {
        let ring_buf = crate::ebpf::event_reader::ringbuf_from_fd(fd)?;
        info!("DNS_EVENTS RingBuf reader initialized from warden fd");
        Ok(Self { ring_buf })
    }

    /// Run the DNS event reader loop, sending parsed events to `tx`.
    ///
    /// Exits when the `cancel` token is triggered, the `RingBuf` errors, or
    /// the runtime shuts down.
    /// `observer` accounts for what this loop drains and for what it throws
    /// away on a full channel.
    pub async fn run(
        self,
        tx: mpsc::Sender<AgentEvent>,
        cancel: CancellationToken,
        observer: RingBufObserver,
    ) {
        let mut async_fd = self.ring_buf;

        loop {
            let mut guard = tokio::select! {
                () = cancel.cancelled() => {
                    info!("DNS event reader cancelled");
                    break;
                }
                result = async_fd.readable_mut() => {
                    match result {
                        Ok(guard) => guard,
                        Err(e) => {
                            error!("DNS RingBuf readable error: {e}");
                            break;
                        }
                    }
                }
            };

            // One clock read per batch, not per record.
            let now_ns = observer.now_ns();
            let rb = guard.get_inner_mut();
            let mut drained = 0usize;
            while let Some(item) = rb.next() {
                drained += 1;
                let bytes: &[u8] = &item;
                let header_size = std::mem::size_of::<DnsEvent>();
                if bytes.len() >= header_size {
                    // SAFETY: DnsEvent is #[repr(C)] with known layout (64 bytes).
                    // The kernel writes this exact layout. We verify the length above.
                    let header =
                        unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<DnsEvent>()) };

                    let payload_len = header.dns_payload_len as usize;
                    let payload = if let Some(payload_end) = header_size.checked_add(payload_len)
                        && payload_end <= bytes.len()
                    {
                        bytes[header_size..payload_end].to_vec()
                    } else {
                        // Overflow or partial payload - take what we have
                        bytes[header_size..].to_vec()
                    };

                    let mut event = AgentEvent::Dns { header, payload };
                    observer.accept(now_ns, &mut event);
                    if tx.try_send(event).is_err() {
                        observer.dropped("channel_full");
                        debug!("DNS event channel full, dropping event");
                    }
                } else {
                    // Shorter than the header the kernel is contracted to
                    // write. Counted rather than skipped: an unreadable record
                    // is a loss, and silence would hide it.
                    observer.dropped("truncated_record");
                }
            }

            guard.clear_ready();
            observer.drain_pass(DrainTrigger::Wakeup, drained);
        }
    }
}
