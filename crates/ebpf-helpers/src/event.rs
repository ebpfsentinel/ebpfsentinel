//! Shared event emission macro for eBPF programs.
//!
//! Eliminates ~40 lines of copy-pasted `emit_event()` functions across
//! TC and XDP programs. Each program passes its own RingBuf map, metric
//! map, event type constant, and optional custom field overrides.

/// Emit a `PacketEvent` to a `RingBuf` with backpressure protection.
///
/// # Parameters
/// - `$ringbuf`: the `RingBuf` map static
/// - `$metrics`: the `PerCpuArray<u64>` metrics map static
/// - `$metric_dropped`: metric index for events-dropped counter
/// - `$src_addr`, `$dst_addr`: `&[u32; 4]`
/// - `$src_port`, `$dst_port`: `u16`
/// - `$protocol`: `u8`
/// - `$event_type`: `u8` constant (EVENT_TYPE_*)
/// - `$action`: `u8`
/// - `$rule_id`: `u32`
/// - `$flags`: `u8`
/// - `$vlan_id`: `u16`
///
/// # Optional: socket_cookie (TC context)
/// Append `; tc $ctx` to populate `socket_cookie` from a `TcContext`:
/// ```ignore
/// emit_packet_event!(EVENTS, METRICS, 3, &src, &dst, sp, dp, proto,
///     EVENT_TYPE_IDS, action, rule_id, flags, vlan; tc ctx);
/// ```
///
/// Without the `; tc $ctx` suffix, `socket_cookie` and `pkt_len` are set to
/// 0 (XDP mode, no context handed in). With it, `pkt_len` is the socket
/// buffer's length.
///
/// The commit wakes the reader only once a batch has built up (see
/// [`crate::ringbuf::submit_flags`]); the reader drains the rest on its tick.
#[macro_export]
macro_rules! emit_packet_event {
    // TC variant with an explicit cgroup id, for a caller that resolved the
    // cgroup itself (and counts how often it found one).
    ($ringbuf:expr, $metrics:expr, $metric_dropped:expr,
     $src_addr:expr, $dst_addr:expr, $src_port:expr, $dst_port:expr,
     $protocol:expr, $event_type:expr, $action:expr, $rule_id:expr,
     $flags:expr, $vlan_id:expr ; tc $ctx:expr, cgroup $cgroup_id:expr) => {{
        let backlog = $crate::ringbuf::avail_data(&$ringbuf);
        if backlog > $crate::ringbuf::backpressure_threshold(&$ringbuf) {
            $crate::increment_metric!($metrics, $metric_dropped);
            return;
        }
        if let Some(mut entry) = $ringbuf.reserve_untyped::<ebpf_common::event::PacketEvent>(0) {
            let ptr = entry.as_mut_ptr();
            unsafe {
                (*ptr).timestamp_ns = aya_ebpf::helpers::bpf_ktime_get_boot_ns();
                (*ptr).src_addr = *$src_addr;
                (*ptr).dst_addr = *$dst_addr;
                (*ptr).src_port = $src_port;
                (*ptr).dst_port = $dst_port;
                (*ptr).protocol = $protocol;
                (*ptr).event_type = $event_type;
                (*ptr).action = $action;
                (*ptr).flags = $flags;
                (*ptr).rule_id = $rule_id;
                (*ptr).vlan_id = $vlan_id;
                (*ptr).cpu_id = aya_ebpf::helpers::bpf_get_smp_processor_id() as u16;
                // `Borrow` takes the context whether the caller holds it or a
                // reference to it.
                let skb: &aya_ebpf::programs::TcContext = ::core::borrow::Borrow::borrow(&$ctx);
                (*ptr).socket_cookie =
                    aya_ebpf::helpers::bpf_get_socket_cookie($crate::raw_skb(skb) as *mut _);
                (*ptr).pkt_len = skb.len();
                (*ptr).cgroup_id = $cgroup_id;
                (*ptr).cgroup1_id = 0;
                (*ptr).rss_hash = 0;
                (*ptr).rss_hash_type = 0;
                (*ptr).rx_hw_timestamp_ns = 0;
                (*ptr)._pad = 0;
            }
            entry.submit($crate::ringbuf::submit_flags(backlog));
        } else {
            $crate::increment_metric!($metrics, $metric_dropped);
        }
    }};

    // TC variant: with socket_cookie from TcContext
    ($ringbuf:expr, $metrics:expr, $metric_dropped:expr,
     $src_addr:expr, $dst_addr:expr, $src_port:expr, $dst_port:expr,
     $protocol:expr, $event_type:expr, $action:expr, $rule_id:expr,
     $flags:expr, $vlan_id:expr ; tc $ctx:expr) => {{
        let backlog = $crate::ringbuf::avail_data(&$ringbuf);
        if backlog > $crate::ringbuf::backpressure_threshold(&$ringbuf) {
            $crate::increment_metric!($metrics, $metric_dropped);
            return;
        }
        if let Some(mut entry) = $ringbuf.reserve_untyped::<ebpf_common::event::PacketEvent>(0) {
            let ptr = entry.as_mut_ptr();
            unsafe {
                (*ptr).timestamp_ns = aya_ebpf::helpers::bpf_ktime_get_boot_ns();
                (*ptr).src_addr = *$src_addr;
                (*ptr).dst_addr = *$dst_addr;
                (*ptr).src_port = $src_port;
                (*ptr).dst_port = $dst_port;
                (*ptr).protocol = $protocol;
                (*ptr).event_type = $event_type;
                (*ptr).action = $action;
                (*ptr).flags = $flags;
                (*ptr).rule_id = $rule_id;
                (*ptr).vlan_id = $vlan_id;
                (*ptr).cpu_id = aya_ebpf::helpers::bpf_get_smp_processor_id() as u16;
                // `Borrow` takes the context whether the caller holds it or a
                // reference to it.
                let skb: &aya_ebpf::programs::TcContext = ::core::borrow::Borrow::borrow(&$ctx);
                (*ptr).socket_cookie =
                    aya_ebpf::helpers::bpf_get_socket_cookie($crate::raw_skb(skb) as *mut _);
                (*ptr).pkt_len = skb.len();
                // The cgroup of the socket the packet carries, never the task
                // the CPU happens to run: 0 for a packet without a full
                // socket (ingress before demux, forwarded traffic), and
                // userspace then falls back to /proc parsing.
                (*ptr).cgroup_id =
                    aya_ebpf::helpers::generated::bpf_skb_cgroup_id($crate::raw_skb(skb) as *mut _);
                // Zero the trailing fields this TC path does not populate.
                // `RingBuf::reserve` returns uninitialised storage, so leaving
                // them unset would leak stale kernel ring-buffer bytes to
                // userspace. These metadata fields are only available in the
                // XDP datapath (RSS hash / HW timestamp) or are not collected
                // here (cgroup v1 inode).
                (*ptr).cgroup1_id = 0;
                (*ptr).rss_hash = 0;
                (*ptr).rss_hash_type = 0;
                (*ptr).rx_hw_timestamp_ns = 0;
                (*ptr)._pad = 0;
            }
            entry.submit($crate::ringbuf::submit_flags(backlog));
        } else {
            $crate::increment_metric!($metrics, $metric_dropped);
        }
    }};

    // XDP variant: no socket_cookie, cgroup_id unavailable in XDP context
    ($ringbuf:expr, $metrics:expr, $metric_dropped:expr,
     $src_addr:expr, $dst_addr:expr, $src_port:expr, $dst_port:expr,
     $protocol:expr, $event_type:expr, $action:expr, $rule_id:expr,
     $flags:expr, $vlan_id:expr) => {{
        let backlog = $crate::ringbuf::avail_data(&$ringbuf);
        if backlog > $crate::ringbuf::backpressure_threshold(&$ringbuf) {
            $crate::increment_metric!($metrics, $metric_dropped);
            return;
        }
        if let Some(mut entry) = $ringbuf.reserve_untyped::<ebpf_common::event::PacketEvent>(0) {
            let ptr = entry.as_mut_ptr();
            unsafe {
                (*ptr).timestamp_ns = aya_ebpf::helpers::bpf_ktime_get_boot_ns();
                (*ptr).src_addr = *$src_addr;
                (*ptr).dst_addr = *$dst_addr;
                (*ptr).src_port = $src_port;
                (*ptr).dst_port = $dst_port;
                (*ptr).protocol = $protocol;
                (*ptr).event_type = $event_type;
                (*ptr).action = $action;
                (*ptr).flags = $flags;
                (*ptr).rule_id = $rule_id;
                (*ptr).vlan_id = $vlan_id;
                (*ptr).cpu_id = aya_ebpf::helpers::bpf_get_smp_processor_id() as u16;
                (*ptr).socket_cookie = 0;
                // No context to read the frame length from here.
                (*ptr).pkt_len = 0;
                // XDP runs before any task context; cgroup_id is always 0.
                (*ptr).cgroup_id = 0;
                // Zero the trailing fields this generic path does not populate.
                // `RingBuf::reserve` returns uninitialised storage; callers that
                // collect RSS hash / HW timestamp do so via the manual emit
                // path. Leaving them unset would leak stale ring-buffer bytes.
                (*ptr).cgroup1_id = 0;
                (*ptr).rss_hash = 0;
                (*ptr).rss_hash_type = 0;
                (*ptr).rx_hw_timestamp_ns = 0;
                (*ptr)._pad = 0;
            }
            entry.submit($crate::ringbuf::submit_flags(backlog));
        } else {
            $crate::increment_metric!($metrics, $metric_dropped);
        }
    }};
}
