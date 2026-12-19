# eBPFsentinel - Performance

## Summary

Against what you run today, each side loaded alone on the same 4-vCPU VM and
timed in one run (2026-12-16):

| question | answer |
|---|---|
| flood dropped by 10 000 deny rules | **5.3 Mpps** at 0.39 core per Mpps; nftables set 4.4 Mpps at 0.54, iptables 0.02 Mpps |
| flood held to a per-source rate limit, 250 sources | **4.34 Mpps** at 0.53 core per Mpps; nftables 3.24 at 0.85, iptables 2.88 at 0.87 |
| L4 load balancer against IPVS, nftables DNAT and HAProxy | lowest p99 latency in both runs, rates within 10 to 15 percent of each other, a third of HAProxy's CPU |

What it costs on your node, measured 2026-11-08, before the rate limiter's
tables were shared by every CPU (a re-run is due, see each section):

| question | answer |
|---|---|
| kernel time per received packet, benchmark configuration, OSS | about **1.5 µs** at 25 kpps, 1.1 µs at 84 kpps (7 eBPF programs on the path) |
| kernel time per received packet, benchmark configuration, Enterprise | about **1.7 µs** at 25 kpps, 1.3 µs at 84 kpps (7 eBPF programs on the path) |
| eBPF CPU at 84 kpps on a 4-vCPU node, the highest rate measured | **0.1 core** OSS, 0.11 core Enterprise |
| agent container memory, every feature on | 293 MiB steady, 313 MiB peak while loading |
| locked map memory, every feature on | 184 MB on 4 vCPUs, 220 MB on 8 (about 9 MB per CPU) |
| agent RSS, every feature on | 151 MB, plus 7 MB for the warden |
| throughput loss on a real NIC, native XDP | within noise (kernel 6.17); generic XDP loses about 23% |

No packet rate above 84 kpps has been measured with the whole benchmark
configuration loaded: that is what one pktgen stream over this lane's virtual
NIC reached. The floods below reach 5.5 Mpps with one feature loaded at a time.

Every figure comes from VMs on a laptop, which moves a lane by up to 20 percent
between runs: compare figures within one run, never across two.

## Against netfilter, IPVS and HAProxy

Each side is loaded alone on the same 4-vCPU agent VM (kernel 7.0, vmxnet3)
and timed in the same run; the raw files are in `results/` under 2026-12-16.

### Firewall flood

A flood through a veth pair that the node cannot keep up with
(`17-firewall-saturation.bats`): what the node absorbs, and the softirq it
spends per million packets a second.

| deny rules | agent | nftables set | iptables | nftables list |
|---:|---|---|---|---|
| 1 000 | 5.14 Mpps, 0.41 core/Mpps | 4.48 Mpps, 0.52 | 0.23 Mpps | 0.11 Mpps |
| 10 000 | 5.33 Mpps, 0.39 core/Mpps | 4.37 Mpps, 0.54 | 0.02 Mpps | 0.01 Mpps |

A rule list in iptables or nftables walks every rule for every packet; the
agent and an nftables set look the packet up once, and the agent does it before
the kernel builds a socket buffer. From one source, over three rounds, the agent
absorbs 5.38 to 5.57 Mpps against 4.47 to 5.41 for the set.

### Firewall at a fixed rate

The same exact port rules on the two-machine lane, at the 50 to 56 kpps one
sender reaches, 64 and 1518-byte frames, traffic hitting the last rule and
hitting none. Node cores busy, the range over those four cases
(`results/2026-12-16-firewall-fixed-rate.json`):

| deny rules | agent | nftables set | iptables |
|---:|---|---|---|
| 10 | 0.05 to 0.06 | 0.03 to 0.04 | 0.03 to 0.04 |
| 1 000 | 0.05 to 0.09 | 0.02 to 0.04 | 0.27 to 0.69 |
| 10 000 | 0.04 to 0.08 | 0.01 to 0.03 | 0.43 to 0.73 |

At this rate an nftables set spends less than the agent; under flood the order
reverses. iptables is `iptables-nft`.
Three agent cells are left out: the sender's NAT lost its carrier and they ran
at 6 to 30 kpps.

### Rate-limit flood

250 sources each held to 1000 packets a second, flooding together
(`18-ratelimit-saturation.bats`).

| side | absorbed | core per Mpps |
|---|---:|---:|
| agent | 4.34 Mpps | 0.53 |
| nftables dynamic set | 3.24 Mpps | 0.85 |
| iptables `hashlimit` | 2.88 Mpps | 0.87 |

All three sides let the same 4.43 million packets through: the limit holds
everywhere, and the agent spends the least CPU holding it.

### Load balancer

Traffic in transit through the agent VM to nginx backends
(`16-baseline-loadbalancer.bats`, three VMs, median of three windows).

| side | new connections/s (p99) | kept connections, requests/s (p99) | one TCP stream |
|---|---:|---:|---:|
| agent | 5231 (28 ms), 1.14 cores | 23 773 (7.2 ms) | 1.47 Gbps |
| IPVS | 5150 (31 ms), 1.24 cores | 22 069 (10.4 ms) | 1.92 Gbps |
| nftables DNAT | 4962 (37 ms), 0.98 cores | 24 960 (8.3 ms) | 1.72 Gbps |
| HAProxy | 5072 (44 ms), 3.20 cores | 20 696 (10.7 ms) | 1.54 Gbps |
| IPVS, GRO and TSO off | 4335 (34 ms) | 23 817 (152 ms) | 0.42 Gbps |

A second run the same day put the agent first on one stream (1.73 Gbps
against 1.62 for IPVS) and behind on new connections: the four sides trade
places by 10 to 15 percent between runs. On one stream every eBPF program
together takes under 10 percent of the node's 7.7 µs per packet; the rest is
the virtual NIC handing XDP one frame at a time while the kernel sides forward
GRO aggregates. The lane carries 2.1 Gbps on one stream with no balancer, so
it cannot show a balancer above that.

## CPU per packet

The agent runs the benchmark configuration,
`tests/perf/fixtures/config-ebpf-benchmark.yaml`: firewall, IPS, intrusion
detection, rate limiting, connection tracking, NAT and threat intelligence,
not every feature (no load balancer, QoS, scrub, DLP or L7 inspection). The
Enterprise agent runs the same file with the enterprise block of
`ebpfsentinel-enterprise/tests/perf/fixtures/enterprise-features.yaml`
appended. Each figure is the median of three 15 s windows, in nanoseconds of
eBPF run time per packet the NIC received.

| rate | OSS | Enterprise |
|---|---:|---:|
| 25 kpps | 1548 ns | 1711 ns |
| 50 kpps | 1231 ns | 1352 ns |
| 84 kpps | 1145 ns | 1289 ns |

Cost per packet falls as the rate rises: the fixed part (a cold cache line,
the first packet of a flow) is shared by more packets. Enterprise costs 10 to
13% more, mostly in `tc_ids` and `xdp_firewall`.

This run predates the rate limiter's buckets and connection table being shared
by every CPU; the next run of `bench-oss-vs-enterprise.sh` replaces it.

### Test environment

| parameter | value |
|---|---|
| Measured | 2026-11-08 |
| Kernel | 7.0.0-42-generic |
| Machine | 4 vCPU / 3.9 GB |
| Topology | two VMware guests, vmxnet3 at 10 Gbps |
| Traffic | pktgen, 64-byte UDP frames |
| Configuration | `tests/perf/fixtures/config-ebpf-benchmark.yaml` |
| Builds | OSS `498ef8b9`, Enterprise `4b50c3a` |
| Results | `ebpfsentinel-enterprise/tests/perf/results/2026-11-08-pktgen-64/` |
| Record | `tests/integration/records/2026-11-08-datapath-matrix.md` |

### What that means in cores

Derived, not measured: the highest cost per packet above, 1.7 µs, taken as an
upper bound and multiplied by the rate. The lane measured up to 84 kpps, where
the cost is lower.

| packet rate | eBPF CPU | example |
|---:|---:|---|
| 100 kpps | 0.2 core | 1.2 Gbps of 1500-byte packets |
| 400 kpps | 0.7 core | 5 Gbps of 1500-byte packets |
| 830 kpps | 1.4 cores | 10 Gbps of 1500-byte packets |

Packets per second set the cost, not bits: a flood of small packets costs far
more than the same bandwidth of full-size ones. The kernel spreads packets over
the NIC's receive queues, so this CPU is spread over as many cores.

### Where the time goes (25 kpps)

| program | OSS | Enterprise |
|---|---:|---:|
| `xdp_firewall` | 882 ns | 952 ns |
| `drop_reason_kfree_skb` | 216 ns | 242 ns |
| `tc_conntrack` | 177 ns | 175 ns |
| `tc_ids` | 140 ns | 234 ns |
| `tc_nat_ingress` | 41 ns | 44 ns |
| `tc_dns` | 36 ns | 38 ns |
| `tc_threatintel` | 35 ns | 33 ns |
| **total** | **1530 ns** | **1719 ns** |

`xdp_ratelimit` is reached from `xdp_firewall` by a tail call, which the kernel
bills to the program entered, so it reads inside the `xdp_firewall` row.
`tc_nat_egress` is on the egress hook and costs nothing on a received packet.
The total covers the same windows as the rows, so it differs slightly from the
median above.

## Memory

Measured 2026-11-08 on kernel 7.0.0-42-generic, in the VMware agent guest of
`tests/integration/vagrant` (3.9 GB), each figure the median of three agent
starts, the peak the highest of the three. The OSS agent runs under the warden
in its own user namespace over a BPF token, as the chart runs it.
The table is the 4 vCPU run; at 8 vCPUs the steady cgroup and the peak moved by under
5 MiB. Every start is in `results/2026-11-08-memory-footprint.json`.

| configuration | programs | maps | map memory | agent RSS | steady cgroup | startup peak |
|---|---:|---:|---:|---:|---:|---:|
| No feature enabled | 20 | 27 | 31.0 MB | 117 MB | 160 MiB | 180 MiB |
| Firewall only | 22 | 71 | 47.5 MB | 120 MB | 180 MiB | 200 MiB |
| Rate limiting only | 24 | 91 | 95.1 MB | 122 MB | 201 MiB | 221 MiB |
| Threat intelligence only | 21 | 36 | 32.8 MB | 119 MB | 164 MiB | 186 MiB |
| Benchmark configuration | 29 | 127 | 133.7 MB | 134 MB | 240 MiB | 260 MiB |
| Every feature but the load balancer | 50 | 181 | 181.5 MB | 149 MB | 290 MiB | 310 MiB |
| Every feature enabled | 51 | 189 | 183.9 MB | 151 MB | 293 MiB | 313 MiB |

- **map memory**: `bytes_memlock` summed over every map the start created,
  what the kernel reserved whether a slot is used or not.
- **agent RSS**: the agent's `VmRSS`, about 40 MB of it the mapped binary.
- **steady cgroup**: `memory.current` of the agent's cgroup 30 s after it is
  ready, which is what a container memory limit is compared with.
- **startup peak**: `memory.peak` of the same cgroup, what the limit has to
  hold while the kernel verifies the programs.
- "No feature enabled" still loads the programs that run whatever the
  configuration says (process and drop tracepoints, socket attribution, the
  BPF LSM guards). "Every feature enabled" is
  `tests/integration/fixtures/config-ebpf-all-programs.yaml`.

### Sizing a node

- **The container limit** sees the steady cgroup figure, 293 MiB with every
  feature enabled, and during start the peak, about 20 MiB higher in every
  configuration. Neither moves with the CPU count. The chart's 512Mi default
  keeps about 60% over the peak; the enterprise chart's 640Mi keeps about 40%
  over its own.
- **The node** pays the per-CPU copies of per-CPU maps outside any container:
  the kernel charges them to no cgroup, so no limit holds them and the
  scheduler never sees them. On 2026-11-08 that was about 7.9 MiB per possible
  CPU with every feature on.
- **Since then** the rate limiter's buckets and connection table
  (`RL_BUCKETS`, `CONN_TABLE`) are one table shared by every CPU. They carried
  5.8 of the 9 MB the map memory grew by per CPU; that part no longer grows
  with the CPU count and is now charged to the agent's cgroup. What remains per
  CPU, mostly QoS and the per-source DDoS tables, is about 3 MB by the figures
  below; the next run of `measure-footprint.sh` replaces this estimate. On a
  large node, reserve it in the kubelet's `kube-reserved` or `system-reserved`
  memory.

## Throughput on a real NIC

Measured on kernel 6.17, below today's 6.18 floor, so it is due a re-run. Two
VMs over vmxnet3, iperf3, one TCP flow, idle host; the link reaches about
8.3 Gbps with no agent. Each loss is against a baseline taken on the same path
at the same time.

| feature enabled alone | throughput loss |
|---|---:|
| firewall (XDP) | within noise |
| IDS (TC) | within noise |
| NAT egress (TC) | 1.5% |
| scrub (TC) | 1.5% |
| DNS capture (TC) | 2.5% |
| QoS (TC) | 3.1% |
| conntrack (TC) | 5.5% |

| XDP mode | throughput | loss |
|---|---:|---:|
| no agent | 7.76 Gbps | - |
| native (`xdp`) | 7.84 Gbps | within noise |
| generic (`xdpgeneric`) | 6.0 Gbps | 23% |

Generic XDP runs after the kernel has built an `sk_buff`, so it loses what
makes XDP fast; `xdp_mode: auto` picks native wherever the driver supports it.
With a rate limit configured, a throughput test measures the limit: at
100 000 pps allowed, an iperf3 flood is cut to about 1.4 Gbps by design.

## API write latency

Bulk writes through the REST API from the same host (loopback is exempt from
the write rate limit). The cost is the HTTP round trip, not the map write.

| operation | per call |
|---|---:|
| IPS blacklist entry | 21-24 ms |
| NPTv6 prefix rule | 26-38 ms |

From another host the API allows a burst of 60, then 1 request per second per
address (`agent.api_rate_limit.*`).

## Reproducing

```bash
# Against netfilter: on the agent VM, from /home/vagrant/ebpfsentinel/tests/perf
sudo bats 17-firewall-saturation.bats 18-ratelimit-saturation.bats
# Load balancer (three VMs), from tests/integration/
./scripts/run-in-3vm.sh --suite perf/16

# Cost of each program (root, built objects; three programs call kfuncs
# exported by these modules)
sudo modprobe -a fou fou6 xfrm_interface
cargo xtask ebpf-build && sudo target/release/xtask ebpf-cost

# CPU per packet (two VMs, pktgen)
../../../ebpfsentinel-enterprise/tests/perf/bench-oss-vs-enterprise.sh

# Memory: maps, RSS, steady cgroup and startup peak (agent VM), then the
# tables; again with AGENT_VM_CPUS=8 for the per-CPU growth
tests/perf/measure-footprint.sh --launch oss --out DIR
tests/perf/measure-footprint.sh --launch enterprise-token \
    --enterprise-bin PATH --license FILE --out DIR
tests/perf/measure-footprint.sh --summary DIR

# Throughput on a real NIC (two VMs, iperf3), from tests/integration/
./scripts/run-in-2vm.sh --performance
```

Run on an idle host, one suite at a time: the vmxnet3 baseline halves when the
host is busy.

## Details

The figures behind the ones above, for whoever changes a program or sizes a
large node.

### Cost of each program

<details>
<summary>Each program alone through <code>BPF_PROG_TEST_RUN</code></summary>

`cargo xtask ebpf-cost` runs each program alone, a million times on one 64-byte
UDP frame, best of three. It is repeatable to a few nanoseconds, so it is the
tool for measuring a change to one program. Each program runs once with its
lookups running and missing, once with its tables marked empty so the lookups
are skipped.

| program | hook | lookups run | lookups skipped |
|---|---|---:|---:|
| `tc_qos`, `tc_qos_ingress` | TC | 220 ns | 5 ns |
| `xdp_firewall` | XDP | 47 ns | 19 ns |
| `xdp_ratelimit` | XDP | 39 ns | 27 ns |
| `tc_ids` | TC | 31 ns | 11 ns |
| `xdp_firewall_reject` | XDP | 23 ns | 24 ns |
| `xdp_loadbalancer` | XDP | 15 ns | 16 ns |
| `xdp_ratelimit_syncookie` | XDP | 12 ns | 13 ns |
| `tc_nat_ingress`, `tc_nat_egress`, `tc_conntrack` | TC | 7-8 ns | 7-8 ns |
| `tc_dns`, `tc_threatintel`, `tc_scrub`, `xdp_pass`, `xdp_vip_announcer` | both | 5-7 ns | 5-11 ns |

- **5 ns is the floor**, the cost of the test loop itself.
- **The shaper is the heaviest when it runs**: up to thirty hash lookups to
  classify a packet. With no shaping rule it costs nothing.
- **These are lower bounds**: no rule matches and no configuration is loaded,
  so `tc_conntrack` is 6 ns here and 177 ns on live traffic. Size with the
  per-packet figures above.

</details>

### What reading the first segment costs

<details>
<summary>The L7 reader in <code>tc_ids</code>, paid once per flow</summary>

`tc_ids` reads the first data segment of a flow on a listed L7 port and judges
it against the rules that compile to it; every later segment skips the reader.
`the_first_segment_cost_in_the_kernel` in
`crates/adapters/tests/ebpf_prog_test_run.rs` runs, four hundred times, a SYN,
the recorded first segment, then that segment again as a later one, with 64
deny rules that never match, and prints the medians (agent VM, Ubuntu 24.04
HWE kernel; the test fails above 100 µs):

| first segment | judged | later segment | added by the reader |
|---|---:|---:|---:|
| curl GET (port 80) | 2297 ns | 1167 ns | 1130 ns |
| OpenSSL, classical groups (443) | 1936 ns | 1175 ns | 761 ns |
| Chrome (443) | 1736 ns | 1140 ns | 596 ns |

The same reader runs in userspace as `judge()`, benched by `cargo bench -p
ebpfsentinel-domain --bench l7_edge_reader` (criterion, median, workstation):

| first segment | 3 rules | 64 rules |
|---|---:|---:|
| curl GET | 170 ns | 743 ns |
| curl POST | 145 ns | 1585 ns |
| OpenSSL, classical groups | 109 ns | 644 ns |
| OpenSSL, hybrid group | 73 ns | 114 ns |
| Chrome | 118 ns | 121 ns |
| HTTP/2 preface | 22 ns | 14 ns |

Every fixture walks the whole list without a match, the costliest outcome.

</details>

### Programs that carry no packet

<details>
<summary>Socket hooks, tracepoints and the LSM, timed on a live kernel</summary>

The kernel offers no test run for LSM programs, socket hooks or probes, so
these are timed with `kernel.bpf_stats_enabled=1`, reading `bpftool prog show`
before and after a known number of events: an upper bound that includes any
preemption. `results/README.md` has the method and every run.

| program | hook | measured | per run | per event | source |
|---|---|---|---:|---:|---|
| `cgroup-attribution` (7 hooks) | `cgroup_sock_addr`, `cgroup_sock`, `sock_ops` | 2026-10-19 | 195 ns | 1364 ns per loopback `connect()` | `results/2026-10-19-attribution-overhead.json` |
| `tracepoint-process` | raw tracepoint | 2026-10-19 | 10713 ns | 21444 ns per `execve()` | `results/2026-10-19-attribution-overhead.json` |
| `tracepoint-drop-reason` | raw tracepoint | 2026-10-30 | 50-53 ns | same, per dropped packet | `results/2026-10-30-kernel-drops-overhead.json` |
| `tracepoint-tcp-health` send timestamps | `sock_ops` | 2026-11-25 | 380-567 ns | 461 ns per 64-byte write, 736 ns per 128 KiB write | `results/2026-11-25-tcp-tx-timestamp-cost.json` |

Not measured yet, and why:

| program | hook | why there is no figure |
|---|---|---|
| `cgroup-attribution` `cgroup_skb` egress, `cgroup-workload-firewall` `cgroup_skb` ingress and egress | `cgroup_skb` | `cargo xtask ebpf-cost` now runs them, but it needs root and loads eBPF, so it has not been run since; the next run fills the table above |
| `cgroup-workload-firewall` socket hooks | `cgroup_sock_addr` | no test run; no perf suite drives it with a rule set loaded |
| `cgroup-clusterip` | `cgroup_sock_addr` | no test run; needs a Kubernetes view with opted-in workloads, which no perf lane provides |
| `cgroup-connect-redirect` | `cgroup_sock_addr`, `sock_ops` | no test run; no perf suite configures a redirect listener |
| `lsm-exec-network`, `lsm-bpf-guard`, `lsm-tamper-guard`, `lsm-write-refusal`, `lsm-host-refuse` | BPF LSM | no test run; the agent guest boots with `bpf` in `lsm=`, so they attach there, but no perf suite times them under `bpf_stats` yet |
| `tracepoint-tcp-health` | raw tracepoint | no timed test run; no perf suite counts its events under `bpf_stats` yet |
| `tracepoint-signal` | raw tracepoint on `sys_enter` | no timed test run; it runs on every syscall of the host, so its figure is a per-syscall cost no suite measures yet |
| `uprobe-crypto`, `uprobe-dlp` | uprobe | no test run for probes; `06-ebpf-feature-overhead-nat-dlp.bats` measures the DLP probe as goodput lost on a local openssl transfer, not per run |

</details>

### Enterprise memory

<details>
<summary>The enterprise agent at 4 vCPUs, over a BPF token and as root</summary>

The perf lane's enterprise block
(`ebpfsentinel-enterprise/tests/perf/fixtures/enterprise-features.yaml`)
appended to each configuration but the first. These starts were taken before
the load balancer's tables were sized from the configuration, which takes
45.5 MB of maps out of every row that turns the load balancer on.

| configuration | launch | programs | map memory | agent RSS | steady cgroup | startup peak |
|---|---|---:|---:|---:|---:|---:|
| No feature enabled | BPF token | 20 | 31.0 MB | 173 MB | 241 MiB | 261 MiB |
| Firewall only | BPF token | 21 | 47.4 MB | 198 MB | 276 MiB | 296 MiB |
| Rate limiting only | BPF token | 22 | 95.0 MB | 201 MB | 296 MiB | 317 MiB |
| Threat intelligence only | BPF token | 21 | 32.8 MB | 199 MB | 261 MiB | 281 MiB |
| Benchmark configuration | BPF token | 27 | 133.6 MB | 213 MB | 336 MiB | 356 MiB |
| Every feature enabled | BPF token | 49 | 229.2 MB | 228 MB | 429 MiB | 450 MiB |
| No feature enabled | root | 20 | 31.0 MB | 171 MB | 265 MiB | 283 MiB |
| Benchmark configuration | root | 27 | 133.6 MB | 211 MB | 361 MiB | 377 MiB |
| Every feature enabled | root | 49 | 229.2 MB | 227 MB | 453 MiB | 471 MiB |

Measured again on 2026-12-19 over a BPF token, after the sizing and with the
programs added since (`results/2026-12-19-enterprise-memory-footprint.json`):

| configuration | launch | programs | map memory | agent RSS | steady cgroup | startup peak |
|---|---|---:|---:|---:|---:|---:|
| Every feature enabled | BPF token | 104 | 182.5 MB | 276 MB | 369 MiB | 437 MiB |
| Every feature, load balancer off | BPF token | 102 | 162.4 MB | 268 MB | 343 MiB | 437 MiB |

</details>

### Which memory a container limit sees

<details>
<summary>Where the map memory is charged, every feature on, 2026-11-08</summary>

A map's memory is charged to the cgroup of the process that created it, except
the per-CPU copies of a per-CPU map's values: they come from the kernel's
per-CPU allocator and show only in the node's `Percpu` line. Measured by
snapshotting every cgroup's `memory.stat` and `/proc/meminfo` before a start
and at steady state:

| | 4 vCPUs | 8 vCPUs |
|---|---:|---:|
| map memory (`bytes_memlock`) | 183.9 MB | 219.8 MB |
| of which per-CPU map types | 62.0 MB | 97.4 MB |
| agent cgroup, `kernel` | 150 MiB | 151 MiB |
| agent cgroup, `percpu` | 15 KiB | 24 KiB |
| agent cgroup, `memory.current` | 293 MiB | 294 MiB |
| node `Percpu` growth (`/proc/meminfo`) | 31.7 MiB | 63.0 MiB |
| node `VmallocUsed` growth | 145.1 MiB | 138.5 MiB |

The same holds as root with capabilities, so it is the kernel's accounting and
not the BPF token path.

</details>

### Per-CPU growth and largest maps

<details>
<summary>Map memory by type and by map, 2026-11-08 (stale for the rate limiter)</summary>

Measured before `RL_BUCKETS` and `CONN_TABLE` became shared tables, and before
`TCP_EDGES`, `QOS_FLOW_STATE` and `DLP_TASK_SOCKET` changed shape; the next run
of `measure-footprint.sh` replaces these tables. Per-CPU maps are sized by
`/sys/devices/system/cpu/possible`, so a hypervisor that reserves CPUs for
hotplug makes every per-CPU map pay for them.

| map type | maps | 4 vCPUs | 8 vCPUs | per extra CPU |
|---|---:|---:|---:|---:|
| hash | 43 | 38.8 MB | 39.4 MB | 0.13 MB |
| lru_hash | 22 | 66.7 MB | 66.7 MB | 0 |
| lru_percpu_hash | 9 | 57.4 MB | 90.4 MB | 8.26 MB |
| ringbuf | 12 | 15.5 MB | 15.5 MB | 0 |
| percpu_hash | 5 | 4.3 MB | 6.6 MB | 0.56 MB |
| array | 51 | 0.9 MB | 0.9 MB | 0 |
| percpu_array | 33 | 0.2 MB | 0.4 MB | 0.04 MB |
| bloom_filter, devmap, prog_array, lpm_trie | 14 | under 0.1 MB | under 0.1 MB | 0 |
| total | 189 | 183.9 MB | 219.8 MB | 8.99 MB |

| map | type | max_entries | value | 4 vCPUs | 8 vCPUs | per extra CPU |
|---|---|---:|---:|---:|---:|---:|
| `RL_BUCKETS` | lru_percpu_hash | 65,536 | 64 B | 22.02 MB | 38.80 MB | 4.19 MB |
| `CONN_TABLE` | lru_percpu_hash | 65,536 | 24 B | 12.06 MB | 18.35 MB | 1.57 MB |
| `QOS_FLOW_STATE` | lru_percpu_hash | 65,536 | 16 B | 9.44 MB | 13.63 MB | 1.05 MB |
| `TCP_EDGES` | percpu_hash | 8,192 | 48 B | 2.56 MB | 4.13 MB | 0.39 MB |
| `LISTENER_ACCEPTS` | lru_percpu_hash | 16,384 | 16 B | 2.62 MB | 3.67 MB | 0.26 MB |
| `SYN_RATE_TRACKER`, `ICMP_RATE_BUCKETS`, `AMP_RATE_BUCKETS`, `FLOOD_COUNTERS` | lru_percpu_hash | 16,384 each | 16 B | 2.36 MB each | 3.41 MB each | 0.26 MB each |
| `HALF_OPEN_COUNTERS` | lru_percpu_hash | 16,384 | 8 B | 1.84 MB | 2.36 MB | 0.13 MB |
| `QOS_CGROUP_COUNTERS` | percpu_hash | 4,096 | 24 B | 0.72 MB | 1.12 MB | 0.10 MB |
| `DROP_COUNTS`, `DROP_WORKLOADS` | percpu_hash | 4,096 each | 8 B | 0.53 and 0.49 MB | 0.66 and 0.62 MB | 0.03 MB each |
| `LB_RR_STATE` | percpu_array | 4,096 | 4 B | 0.16 MB | 0.30 MB | 0.03 MB |
| 32 other maps, metrics and scratch space | percpu_array | 1 to 256 each | 4 to 76 B | 0.06 MB together | 0.10 MB together | 0.01 MB together |

The 25 largest maps (names in full; the kernel keeps 15 characters):

| map | type | max_entries | key | value | 4 vCPUs | 8 vCPUs |
|---|---|---:|---:|---:|---:|---:|
| `RL_BUCKETS` | lru_percpu_hash | 65,536 | 8 B | 64 B | 22.02 MB | 38.80 MB |
| `CONN_TABLE` | lru_percpu_hash | 65,536 | 12 B | 24 B | 12.06 MB | 18.35 MB |
| `QOS_FLOW_STATE` | lru_percpu_hash | 65,536 | 4 B | 16 B | 9.44 MB | 13.63 MB |
| `SOCKET_FLOW` | lru_hash | 65,536 | 40 B | 40 B | 9.44 MB | 9.44 MB |
| `NAT_DNAT_REVERSE_V6` | lru_hash | 65,536 | 40 B | 20 B | 8.39 MB | 8.39 MB |
| `NAT_SNAT_REVERSE_V6` | lru_hash | 65,536 | 40 B | 20 B | 8.39 MB | 8.39 MB |
| `SOCKET_IDENTITY` | lru_hash | 65,536 | 8 B | 40 B | 7.34 MB | 7.34 MB |
| `NETPOL_REPLIES` | lru_hash | 65,536 | 32 B | 8 B | 6.82 MB | 6.82 MB |
| `WORKLOAD_PEER_DESTINATIONS` | hash | 65,536 | 20 B | 8 B | 6.29 MB | 6.29 MB |
| `WORKLOAD_PEER_SOURCES` | hash | 65,536 | 20 B | 8 B | 6.29 MB | 6.29 MB |
| `FW_HASH_5TUPLE` | hash | 65,536 | 16 B | 4 B | 5.77 MB | 5.77 MB |
| `NAT_DNAT_REVERSE` | lru_hash | 65,536 | 16 B | 8 B | 5.77 MB | 5.77 MB |
| `NAT_SNAT_REVERSE` | lru_hash | 65,536 | 16 B | 8 B | 5.77 MB | 5.77 MB |
| `FW_IPSET_V4` | hash | 65,536 | 8 B | 1 B | 5.24 MB | 5.24 MB |
| `EVENTS` | ringbuf | 4,194,304 | 0 B | 0 B | 4.22 MB | 4.22 MB |
| `EVENTS` | ringbuf | 4,194,304 | 0 B | 0 B | 4.22 MB | 4.22 MB |
| `LISTENER_ACCEPTS` | lru_percpu_hash | 16,384 | 20 B | 16 B | 2.62 MB | 3.67 MB |
| `TCP_EDGES` | percpu_hash | 8,192 | 48 B | 48 B | 2.56 MB | 4.13 MB |
| `AMP_RATE_BUCKETS` | lru_percpu_hash | 16,384 | 8 B | 16 B | 2.36 MB | 3.41 MB |
| `FLOOD_COUNTERS` | lru_percpu_hash | 16,384 | 8 B | 16 B | 2.36 MB | 3.41 MB |
| `ICMP_RATE_BUCKETS` | lru_percpu_hash | 16,384 | 8 B | 16 B | 2.36 MB | 3.41 MB |
| `SYN_RATE_TRACKER` | lru_percpu_hash | 16,384 | 8 B | 16 B | 2.36 MB | 3.41 MB |
| `LISTENING_SOCKETS` | lru_hash | 16,384 | 8 B | 64 B | 2.23 MB | 2.23 MB |
| `TCP_RTT` | hash | 8,192 | 48 B | 144 B | 2.10 MB | 2.10 MB |
| `DLP_TASK_SOCKET` | lru_hash | 16,384 | 8 B | 48 B | 1.97 MB | 1.97 MB |

The capacities of `RL_BUCKETS`, `CONN_TABLE` and the per-source DDoS tables are
configuration keys, named in the
[performance tuning guide](https://github.com/ebpfsentinel/ebpfsentinel-docs/blob/main/docs/operations/performance-tuning.md#ebpf-map-sizes).

</details>

### Rule scans verified once

<details>
<summary>Why the startup peak is 20 MiB and not 870 MiB, and what it costs a packet</summary>

The XDP firewall's rule scans run inside global functions, which the verifier
checks once each rather than once per path; before that, every configuration
with the XDP firewall or the rate limiter peaked at about 870 MiB. A global
function is a real call, so there is one per scan rather than one per rule.
`xdp_firewall` through `BPF_PROG_TEST_RUN`, every rule an IPv4 source rule
that misses:

| rules | scans inline (before) | one call per scan (now) | one call per rule (rejected) |
|---:|---:|---:|---:|
| 0 | 68 to 79 ns | 72 to 73 ns | 70 to 72 ns |
| 1 | 88 to 94 ns | 95 to 96 ns | 92 to 93 ns |
| 16 | 173 to 188 ns | 176 to 190 ns | 180 to 194 ns |
| 64 | 414 to 425 ns | 416 to 421 ns | 472 to 483 ns |
| 256 | 1293 to 1336 ns | 1318 to 1424 ns | 1601 to 1642 ns |
| 1024 | 5054 to 5142 ns | 5017 to 5487 ns | 6148 to 6300 ns |

Up to 64 rules nothing moves; from 256 rules a packet pays up to 5 to 7% more.
A call per rule would cost 14 to 20% more.

</details>

### Measuring memory

<details>
<summary>What <code>measure-footprint.sh</code> does</summary>

From the host, with the agent VM of `tests/integration/vagrant` up and the
build synced to it:

- Each agent start runs in a transient systemd service, so its cgroup holds the
  agent and nothing else; the warden runs in a second one.
- Before each start the script stops every agent, detaches every program,
  removes the pins, drops the page cache and snapshots maps, programs,
  `/proc/meminfo` and every cgroup's `memory.stat`; figures count only what
  appeared after.
- The steady reading is taken 30 s after `/readyz` reports ready.
- Three starts per configuration; the table keeps the median steady figure and
  the highest peak. The three agreed within 5 MiB.
- The 8 vCPU run is the same VM brought up again with `AGENT_VM_CPUS=8`.

</details>
