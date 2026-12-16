# eBPFsentinel - Performance

## Summary

| question | answer |
|---|---|
| kernel time per received packet, benchmark configuration, OSS | about **1.5 µs** at 25 kpps, 1.1 µs at 84 kpps (7 eBPF programs on the path) |
| kernel time per received packet, benchmark configuration, Enterprise | about **1.7 µs** at 25 kpps, 1.3 µs at 84 kpps (7 eBPF programs on the path) |
| eBPF CPU at 84 kpps on a 4-vCPU node, the highest rate measured | **0.1 core** OSS, 0.11 core Enterprise |
| flood dropped by 10 000 deny rules, 4 vCPUs | **5.3 to 5.5 Mpps** at 0.39 core per Mpps; nftables set 4.4 to 5.4 at 0.43 to 0.54, iptables 0.02 |
| flood held to a per-source rate limit, 4 vCPUs | **4.34 Mpps** at 0.53 core per Mpps; nftables 3.24 at 0.85, iptables 2.88 at 0.87 |
| load balancer against IPVS, nftables DNAT, HAProxy | lowest p99 latency in both runs, rates within 10 to 15 percent of each other, a third of HAProxy's CPU; one stream 1.5 to 1.7 Gbps against IPVS 1.6 to 1.9 |
| throughput loss, native XDP on a real NIC | within noise |
| throughput loss, generic XDP | about 23% (why `xdp_mode: auto` picks native) |
| locked map memory, every feature on | 184 MB on 4 vCPUs, 220 MB on 8 (about 9 MB per CPU) |
| agent RSS, every feature on | 151 MB, plus 7 MB for the warden |
| agent container memory, every feature on | 293 MiB steady, 313 MiB peak while loading |

No packet rate above 84 kpps has been measured through the benchmark
configuration: that is what one pktgen stream over this lane's virtual NIC
reached with the agent on. A rate per core above it is derived from the cost
per packet, never measured, and this file states none. The saturation runs
under "Against netfilter, IPVS and HAProxy" go to 5.5 Mpps with one feature
loaded at a time, and give their own figures.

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

Cost per packet falls as the rate rises, because the fixed part (a cold cache
line, the first packet of a flow) is shared by more packets.

Enterprise costs 10 to 13% more per packet. At 25 kpps the gap is `tc_ids`
(234 ns against 140 ns), `xdp_firewall` (952 ns against 882 ns) and the drop
reason tracepoint (242 ns against 216 ns).

Against the previous run (2026-09-21, kernel 7.0.0-28: OSS 1458, 1057 and
967 ns at 25, 50 and 90 kpps, Enterprise 1219, 1041 and 865 ns), the chain
gained a seventh program: `drop_reason_kfree_skb`, the kernel drop reason
tracepoint, runs once per packet and costs 216 ns (OSS) and 242 ns
(Enterprise) at 25 kpps. Without it the OSS chain is 1314 ns, within the
lane's 15%; the Enterprise chain without it is 1477 ns, about 22% over its
previous 1208 ns, almost all of it in `xdp_firewall` (952 ns against 630 ns).
An earlier Enterprise build measured 749 ns there on the same lane the same
day as that previous run, so the previous figure sits at the low end of the
lane's spread. This run does not say whether the move to aya 0.3.0 caused the
gap; a run at the previous commit, or `BPF_PROG_TEST_RUN` on `xdp_firewall`
from both builds, would.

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

The rate that matters is packets per second, not bits: a flood of small packets
costs far more than the same bandwidth of full-size ones. The kernel spreads
packets over the NIC's receive queues, so this CPU is spread over as many cores.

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

The kernel bills a tail call to the program that was entered, so
`xdp_ratelimit`, chained from `xdp_firewall` by a tail call, reads inside the
`xdp_firewall` row. `tc_nat_egress` is on the egress hook and costs nothing on
a received packet. The total is the whole chain over the same windows, so it
differs from the 25 kpps cell above, which is the median of three.

## Cost of each program

`cargo xtask ebpf-cost` runs each program alone, a million times on one 64-byte
UDP frame, best of three, through `BPF_PROG_TEST_RUN`. It is repeatable to a
few nanoseconds, so it is the tool for measuring a change to one program.

Each program is run twice: once with its lookups running and missing, and once
with userspace having marked its tables empty so the lookups are skipped.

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

How to read it:

- **5 ns is the floor**, the cost of the test loop itself. Differences of a few
  nanoseconds near it are noise.
- **The shaper is the heaviest program when it runs**: it walks up to thirty
  hash lookups to classify a packet. With no shaping rule loaded it costs
  nothing, and with rules it pays only for the rule shapes in use.
- **These are lower bounds.** No rule matches and no configuration is loaded,
  so `tc_conntrack`, `tc_dns`, `tc_scrub` and `tc_threatintel` return early:
  `tc_conntrack` is 6 ns here and 177 ns on live traffic. Use the per-packet
  figures above for sizing.
- The programs that carry no packet have no row here; the next section
  covers them.

### What reading the first segment costs

`tc_ids` reads the first data segment of a flow on a listed L7 port and judges
it against the rules that compile to it; every later segment of the flow skips
the reader. The test `the_first_segment_cost_in_the_kernel` in
`crates/adapters/tests/ebpf_prog_test_run.rs` runs, four hundred times, a SYN,
the recorded first segment, then that segment again as a later one, through
`BPF_PROG_TEST_RUN` with 64 deny rules that never match (every rule is read
and none ends the walk), and prints the medians. Measured on the agent VM
(Ubuntu 24.04, hardware enablement kernel):

| first segment | judged | later segment | added by the reader |
|---|---:|---:|---:|
| curl GET (port 80) | 2297 ns | 1167 ns | 1130 ns |
| OpenSSL, classical groups (443) | 1936 ns | 1175 ns | 761 ns |
| Chrome (443) | 1736 ns | 1140 ns | 596 ns |

The test fails above 100 microseconds for one segment. The same reader runs in userspace
as `judge()`, benched by `cargo bench -p ebpfsentinel-domain --bench
l7_edge_reader` (criterion, median, workstation):

| first segment | 3 rules | 64 rules |
|---|---:|---:|
| curl GET | 170 ns | 743 ns |
| curl POST | 145 ns | 1585 ns |
| OpenSSL, classical groups | 109 ns | 644 ns |
| OpenSSL, hybrid group | 73 ns | 114 ns |
| Chrome | 118 ns | 121 ns |
| HTTP/2 preface | 22 ns | 14 ns |

Every fixture here is read and walks the whole list without a match, the
costliest outcome. Only a flow's first segment pays the reader, so a
connection pays it once.

## Programs that carry no packet

`BPF_PROG_TEST_RUN` times a program only where it hands it a packet. The kernel
offers no test run for LSM programs, socket hooks (`cgroup_sock_addr`,
`cgroup_sock`, `sock_ops`) or probes, and runs a raw tracepoint once with no
time. These programs are timed on a live kernel instead, with
`kernel.bpf_stats_enabled=1` and `bpftool prog show` read before and after a
known number of events: run time divided by run count, entry to exit, so an
upper bound that includes any preemption.

| program | hook | measured | per run | per event | source |
|---|---|---|---:|---:|---|
| `cgroup-attribution` (7 hooks) | `cgroup_sock_addr`, `cgroup_sock`, `sock_ops` | 2026-10-19 | 195 ns | 1364 ns per loopback `connect()` | `results/2026-10-19-attribution-overhead.json` |
| `tracepoint-process` | raw tracepoint | 2026-10-19 | 10713 ns | 21444 ns per `execve()` | `results/2026-10-19-attribution-overhead.json` |
| `tracepoint-drop-reason` | raw tracepoint | 2026-10-30 | 50-53 ns | same, per dropped packet | `results/2026-10-30-kernel-drops-overhead.json` |
| `tracepoint-tcp-health` send timestamps | `sock_ops` | 2026-11-25 | 380-567 ns | 461 ns per 64-byte write, 736 ns per 128 KiB write | `results/2026-11-25-tcp-tx-timestamp-cost.json` |

The first two were measured on a 4-vCPU Vagrant guest, kernel
7.0.0-28-generic, the fourth on the same guest shape, kernel 7.0.0-44-generic,
the third on a developer workstation, kernel
7.0.0-42-generic, i7-1370P; `results/README.md` has the method and every run.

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

## Memory

Measured 2026-11-08 on kernel 7.0.0-42-generic, in the VMware agent guest of
`tests/integration/vagrant` with 3.9 GB of memory, at 4 and again at 8 vCPUs.
Each figure is the median of three agent starts on an otherwise idle guest,
the peak the highest of the three. The OSS agent runs under the warden in its
own user namespace over a BPF token, as the chart runs it. The table is the
4 vCPU run of the build in the tree; at 8 vCPUs the steady cgroup and the peak
moved by under 5 MiB. The 8 vCPU starts were taken with the call-per-rule
build described below, which the verifier checks the same way: at 4 vCPUs the
two builds' figures sit within 3 MiB of each other.
Every start is in `results/2026-11-08-memory-footprint.json`.

The load balancer's Maglev and backend tables are sized from the services the
configuration lists, with one Maglev ring and 256 backends as the floor while
the load balancer is on. Before that they were reserved whole, 256 rings of
128 KiB and 65,536 backends, which is 45.5 MB of maps at either CPU count:
every feature enabled then read 229.3 MB of maps, 336 MiB steady and a
356 MiB peak. The first, second-to-last and last rows below were measured
again, at 4 vCPUs, after the change; the others load no load balancer, so it
does not move them. The 8 vCPU figures quoted further down are the starts
taken before the change less those 45.5 MB, which are not per-CPU and weigh
the same at both CPU counts.

| configuration | programs | maps | map memory | agent RSS | steady cgroup | startup peak |
|---|---:|---:|---:|---:|---:|---:|
| No feature enabled | 20 | 27 | 31.0 MB | 117 MB | 160 MiB | 180 MiB |
| Firewall only | 22 | 71 | 47.5 MB | 120 MB | 180 MiB | 200 MiB |
| Rate limiting only | 24 | 91 | 95.1 MB | 122 MB | 201 MiB | 221 MiB |
| Threat intelligence only | 21 | 36 | 32.8 MB | 119 MB | 164 MiB | 186 MiB |
| Benchmark configuration | 29 | 127 | 133.7 MB | 134 MB | 240 MiB | 260 MiB |
| Every feature but the load balancer | 50 | 181 | 181.5 MB | 149 MB | 290 MiB | 310 MiB |
| Every feature enabled | 51 | 189 | 183.9 MB | 151 MB | 293 MiB | 313 MiB |

- **map memory** is `bytes_memlock` summed over every map the start created:
  what the kernel reserved for the maps, whether a slot is used or not.
- **agent RSS** is the agent's `VmRSS`, about 40 MB of it the mapped binary.
  The warden adds about 7 MB in a container of its own.
- **steady cgroup** is `memory.current` of the agent's cgroup 30 s after it is
  ready, which is what a container memory limit is compared with.
- **startup peak** is `memory.peak` of the same cgroup: what the limit has to
  hold while the agent loads and the kernel verifies its programs.
- "No feature enabled" still loads the programs that run whatever the
  configuration says (process and drop tracepoints, socket attribution, the
  BPF LSM guards). "Benchmark configuration" is the fixture the CPU figures
  above were measured with; "Every feature enabled" is
  `tests/integration/fixtures/config-ebpf-all-programs.yaml`, which loads every
  program the agent has; "every feature but the load balancer" is the same
  fixture with `loadbalancer.enabled: false`, whose tables are then not
  created at all.

The peak sits about 20 MiB above the steady figure in every configuration,
the same at 8 vCPUs as at 4, so the steady figure is what sizes a limit; the
chart's 512Mi default keeps about 60% over the peak with every feature
enabled. It is the memory the kernel's verifier holds while it checks a
program, charged to the cgroup of the process loading it and freed once the
program is accepted. The XDP firewall's rule scans run inside global
functions, which the verifier checks once each rather than once per path that
reaches them; before that, every configuration attaching the XDP firewall or
the rate limiter peaked at about 870 MiB.

### What verifying the rule scans once costs a packet

A global function is a real call, so it is placed where a packet makes one
call per scan rather than one per rule. What that leaves was measured on the
same guest, the same day, through `BPF_PROG_TEST_RUN` (one 64-byte UDP packet
through `xdp_firewall`, the best of five batches of a million, every rule an
IPv4 source rule that misses):

| rules | scans inline (before) | one call per scan (now) | one call per rule (rejected) |
|---:|---:|---:|---:|
| 0 | 68 to 79 ns | 72 to 73 ns | 70 to 72 ns |
| 1 | 88 to 94 ns | 95 to 96 ns | 92 to 93 ns |
| 16 | 173 to 188 ns | 176 to 190 ns | 180 to 194 ns |
| 64 | 414 to 425 ns | 416 to 421 ns | 472 to 483 ns |
| 256 | 1293 to 1336 ns | 1318 to 1424 ns | 1601 to 1642 ns |
| 1024 | 5054 to 5142 ns | 5017 to 5487 ns | 6148 to 6300 ns |

Each range is the spread between runs of one object: three for the first
column, two for the others. Up to 64 rules the scans cost what they did (421 ns
against 414 to 425 ns); at 256 rules the slower run is 1424 ns against about
1330 ns, up to 7% above the slowest run before. That is the trade-off taken:
about 5 to 7% per packet on a long rule list, against a startup peak that now
sits about 20 MiB above the steady figure instead of about 870 MiB. A call per rule, the other way to verify the
scans once, costs about 14% more at 64 rules and about 20% more from 256.

The CPU-per-packet lane, run the same day with the benchmark configuration,
reads within its own noise:

| rate | OSS before | OSS now | Enterprise before | Enterprise now |
|---|---:|---:|---:|---:|
| 25 kpps | 1575 / 1722 ns/pkt | 1848 ns/pkt | 1675 / 1887 ns/pkt | 1842 ns/pkt |
| 50 kpps | 1237 / 1323 ns/pkt | 1360 ns/pkt | 1315 / 1396 ns/pkt | 1445 ns/pkt |
| highest rate | 1224 / 1211 ns/pkt | 1238 ns/pkt | 1299 / 1158 ns/pkt | 1293 ns/pkt |

"Before" is two runs of the previous object, one in the morning and one
straight after the run of the new one; the two differ by 9 to 13% from each
other at 25 kpps, which is the lane's repeatability rather than the program's
cost.

### Enterprise

The enterprise agent with the perf lane's enterprise block
(`ebpfsentinel-enterprise/tests/perf/fixtures/enterprise-features.yaml`)
appended to each configuration but the first, 4 vCPUs. Under the warden over a
BPF token is how the enterprise chart runs it; as root with capabilities is how
the enterprise lab runs it.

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

At 8 vCPUs, every feature enabled: 265.2 MB of maps, 429 MiB steady and a
450 MiB peak over a BPF token, 456 MiB and 473 MiB as root. Either way the
peak sits about 20 MiB above the steady figure, so the enterprise chart's
640Mi default keeps about 40% over the peak with every feature enabled.
These enterprise starts were taken before the load balancer's tables were
sized from the configuration, which takes the same 45.5 MB of maps out of
every row whose configuration turns the load balancer on.

### Which memory a container limit sees

The map memory column and the steady cgroup column do not add up, and they are
not meant to. A map's memory is charged to the cgroup of the process that
created it, with one exception that matters for sizing: **the per-CPU copies
of a per-CPU map's values are charged to no cgroup at all.** They come from
the kernel's per-CPU allocator and, on this kernel, show in the node's
`Percpu` line and in no cgroup's `memory.stat`, so the node pays for them and
no container limit sees them.

Measured by snapshotting every cgroup's `memory.stat` and the node's
`/proc/meminfo` before a start and again at steady state, every feature
enabled, OSS agent. At 8 vCPUs, map memory, the `kernel` line,
`memory.current` and `VmallocUsed` are the start taken before the load
balancer's tables were sized, less those tables:

| | 4 vCPUs | 8 vCPUs |
|---|---:|---:|
| map memory (`bytes_memlock`) | 183.9 MB | 219.8 MB |
| of which per-CPU map types | 62.0 MB | 97.4 MB |
| agent cgroup, `kernel` | 150 MiB | 151 MiB |
| agent cgroup, `percpu` | 15 KiB | 24 KiB |
| agent cgroup, `memory.current` | 293 MiB | 294 MiB |
| node `Percpu` growth (`/proc/meminfo`) | 31.7 MiB | 63.0 MiB |
| node `VmallocUsed` growth | 145.1 MiB | 138.5 MiB |

No cgroup's `percpu` counter grew by as much as a MiB, the root's included,
while the node's `Percpu` line grew by the size of the per-CPU values. The
same holds as root with capabilities (`Percpu` +33.2 MiB at 4 vCPUs, +66.8 MiB
at 8, nothing charged), so it is the kernel's accounting and not the BPF token
path. Everything else the start allocates (the other maps, the programs,
their BTF) is charged to the agent's cgroup as `kernel` memory; the warden's
cgroup gains about 6 MiB of its own.

So, for sizing:

- **The container limit** sees the steady cgroup figure, 293 MiB (307 MB)
  with every feature enabled, and before that the startup peak, 313 MiB.
  Neither moves with the CPU count: before the load balancer's tables were
  sized, 337 MiB and 358 MiB at 8 vCPUs against 336 MiB and 356 MiB at 4.
- **The node** pays the per-CPU values outside any container, so no pod
  limit holds them and the scheduler, which counts requests, never sees them.
  With every feature enabled at the default capacities that is about
  7.9 MiB per possible CPU, measured as 31.7 MiB on 4 vCPUs and 63.0 MiB on
  8. At the same rate, which is what both measurements fit, a 32-CPU node
  pays about 250 MiB and a 64-CPU node about 500 MiB. On large nodes, reserve
  it in the kubelet's `kube-reserved` or `system-reserved` memory, so the
  scheduler does not hand it to pods.
- **Almost all of it comes from three features.** Rate limiting and DDoS
  protection (`xdp-ratelimit`: `RL_BUCKETS`, `CONN_TABLE` and the per-source
  DDoS tables) and QoS (`QOS_FLOW_STATE`, `QOS_CGROUP_COUNTERS`) carry
  8.1 MB of the 9.0 MB the map memory grows by per CPU. With all three off,
  the programs that load whatever the configuration (socket attribution, TCP
  health, the drop counter) still keep about 0.7 MB per CPU in per-CPU maps:
  6.2 MB on 4 vCPUs and 9.1 MB on 8.
- **The map memory column** is the kernel's own reckoning and includes both.
  It is the figure to compare between configurations, not the one to set a
  limit with.

A kernel that does charge per-CPU memory to the cgroup would move those
7.9 MiB per CPU inside the container limit, on top of both figures; the script
reports where the memory went, so that is one run to find out.

### Per-CPU growth

Per-CPU maps are sized by the CPUs the kernel could ever bring online,
`/sys/devices/system/cpu/possible`, not by the CPUs running now. In this
guest the two are the same (`0-3` with 4 online, `0-7` with 8 online); a
hypervisor that reserves CPUs for hotplug declares more possible CPUs than
it runs, and every per-CPU map pays for them.

Every feature enabled, OSS agent, map memory by type:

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

`hash` grows a little because a preallocated hash map keeps one spare element
per CPU, whatever its `max_entries`, and `LB_MAGLEV`'s element is 128 KiB. The per-CPU tables, each
growing by its value size per slot per CPU:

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

The capacities of `RL_BUCKETS`, `CONN_TABLE` and the five per-source DDoS
tables are configuration keys applied at agent start; the
[performance tuning guide](https://github.com/ebpfsentinel/ebpfsentinel-docs/blob/main/docs/operations/performance-tuning.md#ebpf-map-sizes)
names them.

### Largest maps

Every feature enabled, OSS agent, the 25 largest maps by `bytes_memlock`.
The kernel keeps at most 15 characters of a map's name (`BPF_OBJ_NAME_LEN` is
16 bytes, the last one the terminating NUL), so `bpftool` and the results file
carry the name cut there; the names below are the full ones from the programs'
sources.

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

The two `EVENTS` maps are the event rings of two programs, 4 MiB each. The
4 vCPU column is the start after the load balancer's tables were sized and the
8 vCPU column the start before, which these 25 maps share. `LB_MAGLEV` was the
single largest at 34.10 MB, 256 Maglev lookup tables of 131,074 bytes each; it
now holds one per Maglev service configured, 0.66 MB with the one ring this
fixture gets, and `LB_BACKENDS` and `LB_BACKEND_MAC` hold 256 backends
instead of 65,536.

Three maps have changed shape since these runs and their lines above are the
measured ones, not the current: `TCP_EDGES` is now an `lru_percpu_hash`, so a
full table evicts its oldest edge rather than refusing a new one, at the same
size; `QOS_FLOW_STATE` is keyed by the 40-byte flow (addresses, ports,
protocol) rather than 4 bytes, which grows each of its 65,536 entries by
36 bytes, the same on any number of CPUs since only the value is per CPU; `DLP_TASK_SOCKET` carries a 56-byte value instead of 48. The next run of
the memory script replaces these figures.

### Measuring it

`tests/perf/measure-footprint.sh`, from the host, with the agent VM of
`tests/integration/vagrant` up and the build synced to it:

- Each agent start runs in a transient systemd service of its own, so its
  cgroup holds the agent and nothing else; the warden, when used, runs in a
  second one.
- Before each start the script stops every agent, detaches every XDP and tc
  program, removes the pins, drops the page cache, and snapshots the existing
  maps and programs, the node's `/proc/meminfo` and every cgroup's
  `memory.stat`. Map and program figures count only what appeared after.
- The agent is ready when `/readyz` reports `ebpf_loaded`, or, for the
  configurations that attach no XDP firewall, when `/readyz` answers and the
  number of loaded programs has not changed for three seconds. It was ready
  within 5 s in every start.
- The steady reading is taken 30 s after ready: `memory.current` and
  `memory.stat` of the agent's cgroup, `VmRSS` of each process in it, and
  `bpftool map show` for every new map. The peak is the cgroup's
  `memory.peak` at the same moment.
- Three starts per configuration; the table keeps the start with the median
  steady cgroup figure and the highest peak of the three. The three starts
  agreed within 5 MiB steady and 4 MiB peak.
- The 8 vCPU run is the same VM, halted and brought up again with
  `AGENT_VM_CPUS=8`.

## Against netfilter, IPVS and HAProxy

Each side is loaded alone on the same 4-vCPU agent VM (kernel 7.0, vmxnet3)
and timed in the same run; the raw files are in `results/` under
2026-12-16. The VMs run on a laptop, which moves a lane by up to 20 percent
between runs, so a comparison is read inside one run, never across two.

### Firewall flood

A flood the node cannot keep up with (`17-firewall-saturation.bats`). The
measure is what the node absorbs and the softirq it spends, as core per
million packets a second.

| deny rules | agent | nftables set | iptables | nftables list |
|---:|---|---|---|---|
| 1 000 | 5.14 Mpps, 0.41 core/Mpps | 4.48 Mpps, 0.52 | 0.23 Mpps | 0.11 Mpps |
| 10 000 | 5.33 Mpps, 0.39 core/Mpps | 4.37 Mpps, 0.54 | 0.02 Mpps | 0.01 Mpps |

From one source, three rounds in alternating order, the agent absorbs 5.38
to 5.57 Mpps against 4.47 to 5.41 for the set, and leads five pairs of six.
A rule list in iptables or nftables walks every rule for every packet; the
agent and the set look up once, and the agent does it before the kernel
builds a socket buffer.

### Rate-limit flood

250 sources each held to 1000 packets a second, flooding together
(`18-ratelimit-saturation.bats`).

| side | absorbed | core per Mpps |
|---|---:|---:|
| agent | 4.34 Mpps | 0.53 |
| nftables dynamic set | 3.24 Mpps | 0.85 |
| iptables `hashlimit` | 2.88 Mpps | 0.87 |

Every side lets the same 4.43 million packets through: the limit holds on
all three, the agent holds it for less.

### Load balancer

Traffic in transit through the agent VM (`16-baseline-loadbalancer.bats`,
three VMs, nginx behind, median of three windows).

| side | new connections/s (p99) | kept connections, requests/s (p99) | one TCP stream |
|---|---:|---:|---:|
| agent | 5231 (28 ms), 1.14 cores | 23 773 (7.2 ms) | 1.47 Gbps |
| IPVS | 5150 (31 ms), 1.24 cores | 22 069 (10.4 ms) | 1.92 Gbps |
| nftables DNAT | 4962 (37 ms), 0.98 cores | 24 960 (8.3 ms) | 1.72 Gbps |
| HAProxy | 5072 (44 ms), 3.20 cores | 20 696 (10.7 ms) | 1.54 Gbps |
| IPVS, GRO and TSO off | 4335 (34 ms) | 23 817 (152 ms) | 0.42 Gbps |

A second run the same day put the agent first on one stream (1.73 Gbps
against 1.62 for IPVS) and behind on new connections: the sides trade places
by 10 to 15 percent between runs. On one stream the node spends 7.7 µs a
packet, of which every eBPF program together takes under 10 percent; the
rest is the virtual NIC handing XDP one frame at a time while the kernel
sides forward GRO aggregates. This lane carries 2.1 Gbps on one stream with
no balancer at all, so it shows no balancer above that.

## Throughput on a real NIC

Two VMs over vmxnet3, iperf3, single TCP flow, idle host, kernel 6.17. The
link reaches about 8.3 Gbps with no agent. The paravirtual NIC is CPU-bound on
the host, so absolute Gbps depend on host load; the overheads below are
measured against a baseline taken on the same path at the same time.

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
makes XDP fast. `xdp_mode: auto` picks native wherever the driver supports it.

A benchmark with every feature on and a rate limit configured measures the
rate limit, not the agent: at 100 000 pps allowed, an iperf3 flood is cut to
about 1.4 Gbps by design.

## API write latency

Bulk writes through the REST API from the same host (loopback is exempt from
the write rate limit). The cost is the HTTP round trip, not the map write.

| operation | per call |
|---|---:|
| IPS blacklist entry | 21-24 ms |
| NPTv6 prefix rule | 26-38 ms |

From another host the API allows a burst of 60 then 1 request per second per
address (`agent.api_rate_limit.*`).

## Reproducing

```bash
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
