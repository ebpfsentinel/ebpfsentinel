//! What a packet costs the `QoS` shaper on each path it can take: paced
//! (`qos_pace`, a departure time the fq qdisc honours) against policed
//! (`qos_charge`, the token buckets). Both are the arithmetic `tc-qos` runs
//! per packet, compiled here for the host; the kernel's own cost is measured
//! by `cargo xtask ebpf-cost`.
#![allow(clippy::unwrap_used)]
use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use std::hint::black_box;

use ebpf_common::qos::{
    QOS_DIR_EGRESS, QOS_MODE_POLICE, QosPace, QosPipeConfig, QosPipeState, QosQueueConfig,
    QosQueueState, qos_charge, qos_pace, qos_ps_per_byte,
};

const LEN: u32 = 1_500;
const HORIZON_NS: u64 = 2_000_000_000;

fn pipe(rate_bps: u64) -> QosPipeConfig {
    QosPipeConfig {
        ns_per_byte: 8_000_000_000 / rate_bps,
        burst_bytes: 64 * 1_024,
        delay_ns: 0,
        loss_rate: 0,
        pipe_id: 0,
        enabled: 1,
        group_mask: 0,
        tenant_id: 0,
        direction: QOS_DIR_EGRESS,
        mode: QOS_MODE_POLICE,
        horizon_ms: 0,
    }
}

fn queue(rate_bps: u64) -> QosQueueConfig {
    QosQueueConfig {
        ns_per_byte: 8_000_000_000 / rate_bps,
        burst_bytes: 64 * 1_024,
        weight: 1,
        pipe_id: 0,
        enabled: 1,
        ps_per_byte: u32::try_from(qos_ps_per_byte(rate_bps)).unwrap(),
    }
}

/// One packet per call, the clock moving on by a packet time at line rate:
/// the queue is permanently backlogged, which is when the two paths differ.
fn bench_per_packet(c: &mut Criterion) {
    let mut group = c.benchmark_group("qos_per_packet");
    for &rate in &[10_000_000u64, 1_000_000_000, 10_000_000_000] {
        let ps = qos_ps_per_byte(rate);
        group.bench_with_input(BenchmarkId::new("pace", rate), &ps, |b, &ps| {
            let mut next = 0u64;
            let mut now = 0u64;
            b.iter(|| {
                now += 120;
                match qos_pace(black_box(next), now, 0, LEN, ps, HORIZON_NS) {
                    QosPace::Leave { next: n, .. } => next = n,
                    // Beyond the horizon: the backlog is drained, as fq would.
                    QosPace::Drop => next = now,
                }
            });
        });
        let pipe_cfg = pipe(rate);
        let queue_cfg = queue(rate);
        group.bench_with_input(BenchmarkId::new("police", rate), &rate, |b, _| {
            let mut pipe_state = QosPipeState {
                tokens: 0,
                last_refill_ns: 0,
            };
            let mut queue_state = QosQueueState {
                tokens: 0,
                last_refill_ns: 0,
            };
            let mut now = 0u64;
            b.iter(|| {
                now += 120;
                black_box(qos_charge(
                    &mut pipe_state,
                    &pipe_cfg,
                    &mut queue_state,
                    &queue_cfg,
                    now,
                    u64::from(LEN),
                ))
            });
        });
    }
    group.finish();
}

criterion_group!(benches, bench_per_packet);
criterion_main!(benches);
