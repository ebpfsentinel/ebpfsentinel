# eBPFsentinel - Performance & Benchmark Tests

Dedicated home for the **performance** test suites (throughput overhead, per-feature
cost, control-plane map-op latency, high-pps). They are kept separate from the
functional integration suites (`../integration/suites/`) because they are heavier,
run on the **nightly** CI tier, and assert on latency/throughput/CPU budgets rather
than correctness.

## Layout

```text
tests/perf/
├── README.md
├── Makefile                       # convenience targets (run on the agent VM, as root)
├── BENCHMARK-RESULTS.md           # methodology + recorded resource-consumption numbers
├── measure-footprint.sh           # memory per configuration: maps, RSS, steady cgroup, startup peak (run from the host)
├── fixtures/                      # perf-only agent configs
│   ├── baselines/                 # rulesets of what buyers already run, each citing the upstream page it follows
│   ├── bpf-qdisc/                 # benchmark-only BPF qdiscs perf/09 builds on the agent VM, and its traffic runner
│   ├── xdp-frags/                 # perf/10's agent-side reader: snapshots and BPF_PROG_TEST_RUN timing
│   ├── tx-timestamps/             # perf/12's agent-side iperf3 sender with its CPU and bpf_stats readings
│   └── xdp-tc-meta-handoff/       # benchmark-only XDP and tc programs perf/13 builds on the agent VM, and their runner
├── results/                       # dated output of a run, the source of every figure quoted elsewhere
└── *.bats                         # the perf suites
```

The suites **reuse the integration harness**: they `load '../integration/lib/...'`
(shared helpers, eBPF/VM helpers, `perf_helpers.bash`) and run on the **same agent
VM** provisioned by `../integration/vagrant/`. Only the `.bats` files and their
fixtures live here; there is no separate Vagrant box.

## Suites

| Suite | Measures | Lane |
|-------|----------|------|
| `01-performance-benchmark` | full-stack TCP/UDP throughput overhead + RSS (< 20 % / < 256 MB) | 2VM |
| `02-ebpf-feature-overhead` | incremental per-feature CPU overhead (firewall → IDS → ratelimit → threatintel → conntrack/DDoS) | 2VM |
| `03-ebpf-map-operation-bench` | control-plane map-op latency (firewall / IOC / ratelimit / LB / DNS / IPS-blacklist / NPTv6 bulk load) | local |
| `04-pktgen-high-pps` | ≥ 1 Mpps XDP-drop CPU savings + SYN-cookie path | 2VM (pktgen) |
| `05-ebpf-feature-overhead-extended` | isolated per-feature throughput overhead: scrub, DNS, QoS, conntrack | 2VM |
| `06-ebpf-feature-overhead-nat-dlp` | NAT translation overhead (SNAT egress / DNAT ingress / both) + DLP uprobe SSL-inspection cost | local + 2VM |
| `07-attribution-overhead` | cost of naming the workload behind a flow, per connect() and per execve() | local |
| `08-mass-encryption-kill-latency` | time from a mass encryption verdict to the last process of the run gone, alone and forking a worker per directory | local |
| `09-bpf-qdisc-vs-edt-fq` | shaping by cgroup three ways on the same traffic: tc-qos departure times served by sch_fq, the same served by a BPF qdisc registered as fq, and a BPF qdisc shaping by itself; cost per packet, rate accuracy, fairness, latency | 2VM |
| `10-xdp-frags-pull-cost` | what declaring multi-buffer frames costs xdp_firewall on 1500-byte and jumbo frames against the objects from before the declaration (ns per run, pps, kernel CPU per packet), and what pulling a frame's head into its first buffer costs (`BPF_PROG_TEST_RUN`) | 2VM (pktgen) |
| `11-tamper-guard-verified-insns` | instructions the verifier walks per lsm-tamper-guard program, now and before the cgroup file name comparison moved to `bpf_strcmp`, on one kernel | local |
| `12-tcp-tx-timestamp-cost` | throughput and CPU per write of a TCP sender with `tcp_health` off, with it on and `send_latency` off, and with both on; small writes and bulk writes; sock_ops runs and ns per write | 2VM |
| `13-xdp-tc-meta-handoff` | the parse XDP made handed to the tc ingress chain through the packet's metadata (`bpf_dynptr_from_skb_meta`) against today's parse in the first tc program handed on in `skb->cb`; ns per packet, pps, CPU, and whether the metadata reaches tc on vmxnet3 and veth, tagged or not | 2VM |
| `14-baseline-firewall` | the firewall, with its audit trail off and on, against iptables (nft backend and legacy) and nftables (a rule per port, a set, a set with conntrack off): node CPU at each grid rate in 64 and 1518-byte frames, 10 to 10 000 rules, traffic on the last rule and on none; load time, time to add one rule, memory held; equal verdicts proved first | 2VM (pktgen) |
| `15-baseline-ratelimit` | the per-source rate limit against iptables `hashlimit` (nft backend and legacy) and an nftables dynamic set (with conntrack and without): what one source offered four times its rate lets through as one flow and as many, node CPU at each grid rate from 1 and 1 000 sources, load time, memory held; one flow held to its rate proved first | 2VM (pktgen) |
| `16-baseline-loadbalancer` | the L4 load balancer (dnat, round robin) against IPVS (`-m -s rr`), nftables DNAT (`numgen inc`, the kube-proxy shape) and HAProxy (`mode tcp`, a full proxy): new connections a second with p99 latency, requests a second on kept connections, TCP throughput, node CPU above idle, load time, memory held; thirty connections completed and spread over three backends proved first. A control side, IPVS with GRO and TSO off, shows what forwarding one frame at a time costs on its own; the node's transmit rings are raised to the driver maximum for every side. Run through `scripts/run-in-3vm.sh --suite perf/16` | 3VM (wrk, iperf3) |
| `17-firewall-saturation` | the firewall against nftables (a set, a rule per port) and iptables holding the same 1 000 and 10 000 port rules, flooded through a veth pair with four queues until each stops keeping up: packets a second dropped with many sources and with one, softirq and busy shares of the node; every side's verdict read from Udp NoPorts, and a side with nothing loaded as the reference | local (pktgen, veth) |
| `18-ratelimit-saturation` | the rate limiter against nftables (a dynamic set metering each source) and iptables hashlimit with the same per-source rate and burst, 250 sources flooding through the same veth pair: packets a second the node takes in, and how many each side lets through against the rate it was given; a side with nothing loaded as the reference | local (pktgen, veth) |

Remaining per-feature datapath suites - **L4 LB** (forwarded, 3VM) and **L7**
(HTTP via `run_http_bench`) - are planned alongside these; they need the 3VM
transit lane / an HTTP target and are added once calibrated on the agent VM.

## Running

Perf tests run on the agent VM as root. From `../integration/`:

```bash
make vagrant-up                # bring up the agent VM (shared with integration)
make test-performance          # just the throughput-overhead benchmark (perf/01)
make test-perf                 # the full perf suite (all of tests/perf/*.bats)
```

Or directly on the agent VM:

```bash
cd /home/vagrant/ebpfsentinel/tests/perf
sudo bats 02-ebpf-feature-overhead.bats        # one suite
sudo bats *.bats                               # all
```

### BPF qdisc against the departure time served by fq (perf/09)

The suite runs from the attacker VM, sending from the agent VM to it, so it
runs on the two-machine lane only. On its own, from `../integration/vagrant/`:

```bash
vagrant ssh attacker -c 'cd /home/vagrant/ebpfsentinel/tests/integration && \
  EBPF_2VM_MODE=true AGENT_VM_IP=192.168.56.10 ATTACKER_VM_IP=192.168.56.20 \
  AGENT_CTL_IP=192.168.56.10 AGENT_SSH_KEY=~/.ssh/agent_key \
  EBPFSENTINEL_STRICT_SKIPS=1 bats --timing ../perf/09-bpf-qdisc-vs-edt-fq.bats'
```

or with every other perf suite through `scripts/run-in-2vm.sh --performance`.
`QDISC_BENCH_SECONDS` (default 20) and `QDISC_BENCH_RUNS` (default 3) set the
length and number of runs per profile. The agent VM needs `clang` (provisioner
`bpf-c-toolchain`) and a kernel built with `CONFIG_NET_SCH_BPF`; the qdiscs are
built there by `fixtures/bpf-qdisc/build.sh`, which fetches the kernel's
`bpf_fq` selftest at the running kernel's tag and never commits it. Where the
kernel's BTF carries its kfuncs without the tag bpftool reads to print their
prototypes (Ubuntu's 7.0), `fixtures/bpf-qdisc/kfunc-externs.py` declares the
ones the sources call. The fq arm backed by the BPF qdisc runs first, because
it needs `sch_fq` out of the kernel: the lab boots with
`net.core.default_qdisc=fq`, so the arm lowers the default to `fq_codel`, puts
every interface still on fq back to its default, unloads the module, and
restores the default when it ends. Where the module is built in the arm is
skipped with its reason, and fails under `EBPFSENTINEL_STRICT_SKIPS=1`.

Nothing in `fixtures/bpf-qdisc/` is part of the agent: no crate loads it and no
release carries it. The suite registers each qdisc, measures it, and
unregisters it in teardown, so that no later suite is handed a BPF `fq`.

The report is `/tmp/ebpfsentinel-bpf-qdisc-vs-edt-fq.json` on the attacker VM:
every run's figures, the medians per arm and profile, and each BPF arm's
verdict against today's arm on the criteria written above the last test. Copy
it into `results/` under the run's date, as the other results are kept.

### Multi-buffer XDP frames and the head pull (perf/10)

Answers two questions the header of the suite states with its pass criteria
and limits: whether declaring multi-buffer frames (`BPF_F_XDP_HAS_FRAGS`) costs
xdp_firewall anything on frames that fit one buffer and on jumbo frames, and
what the pull of a frame's head into its first buffer
(`bpf_xdp_pull_data`, counted in `frags_pulled`) costs when it runs. The first
is measured on the wire, pktgen from the attacker VM flooding the agent VM's
`eth1`, current objects against baseline objects in interleaved pairs. The
second is measured with `BPF_PROG_TEST_RUN` on the live program, because a
vmxnet3 or veth frame keeps its headers in the first buffer and the pull never
runs on the wire here: one jumbo frame laid out whole against the same frame
with a 34-byte first buffer (the Ethernet and IPv4 headers in it, the UDP
header past it, so the parse fails and the pull runs), one run per call.

The baseline is the seven `xdp-*` objects of the commit before the
declaration, built and signed on the host, then put on the agent VM where the
suite lays them over a copy of `/usr/local/lib/ebpfsentinel` and bind-mounts
the copy for the baseline arm only, so the agent binary, the other objects,
the kernel and the configuration stay the same. From the repository root:

```bash
git worktree add /tmp/xdp-baseline 44d05584^
(cd /tmp/xdp-baseline && cargo xtask ebpf-build)
mkdir -p /tmp/xdp-baseline-objects
for o in xdp-firewall xdp-firewall-reject xdp-ratelimit xdp-ratelimit-syncookie \
         xdp-loadbalancer xdp-vip-announcer xdp-pass; do
  cp /tmp/xdp-baseline/target/bpfel-unknown-none/release/$o /tmp/xdp-baseline-objects/
done
git rev-parse 44d05584^ > /tmp/xdp-baseline-objects/COMMIT
# Signed with this tree's xtask and the key the lab's objects carry (the
# committed test key unless EBPFSENTINEL_LOADER_SIGNING_KEY/_CERT are set).
cargo xtask ebpf-sign --dir /tmp/xdp-baseline-objects
cd tests/integration/vagrant
vagrant upload /tmp/xdp-baseline-objects /var/tmp/ebpfsentinel-xdp-baseline agent
git worktree remove /tmp/xdp-baseline
```

The suite refuses to start when the baseline's `loader-signing.der` differs
from the one under `/usr/local/lib/ebpfsentinel`. Then, from
`../integration/vagrant/`, with a host-side bound:

```bash
timeout 2700 vagrant ssh attacker -c 'cd /home/vagrant/ebpfsentinel/tests/integration && \
  EBPF_2VM_MODE=true AGENT_VM_IP=192.168.56.10 ATTACKER_VM_IP=192.168.56.20 \
  AGENT_CTL_IP=192.168.56.10 AGENT_SSH_KEY=~/.ssh/agent_key \
  EBPFSENTINEL_STRICT_SKIPS=1 bats --timing ../perf/10-xdp-frags-pull-cost.bats'
```

`XDP_BASELINE_DIR` (default `/var/tmp/ebpfsentinel-xdp-baseline`, on the agent
VM), `XDP_BENCH_SECONDS` (default 20), `XDP_BENCH_PAIRS` (default 3),
`XDP_TESTRUN_RUNS` (default 2000, after `XDP_TESTRUN_WARMUP` 200), `JUMBO_MTU`
(default 9000) and `PULL_LINEAR` (default 34) set the runs; `XDP_MAX_NS_RATIO`,
`XDP_MAX_NS_ABS`, `XDP_MIN_PPS_RATIO` and `XDP_PULL_MAX_NS` the bounds. The
agent VM needs `python3` and `bpftool`. The jumbo test sets both VMs' `eth1` to
`JUMBO_MTU` with the agent stopped, skips with the reason when the path between
the VMs refuses such frames, and puts the MTUs back in teardown. A baseline
that does not attach at the jumbo MTU is recorded as such and leaves the jumbo
criteria without a baseline, which the report says. On vmxnet3, which has no
multi-buffer XDP, both trees attach in generic (SKB) mode at 9000 bytes, the
agent's fallback when the driver refuses native and auto attach; the rows'
`xdp_mode` says so, and the jumbo criteria then compare generic against
generic, where the frame reaches XDP linear and the pull does not run.

### Verifier instruction count of the tamper guard (perf/11)

Reads `verified_insns` for each lsm-tamper-guard program from the objects the
agent VM runs and from the object of the commit before the cgroup file name
comparison moved to `bpf_strcmp`, on the same kernel, loaded three times each.
It is a perf suite because it measures a cost and keeps a dated result; it
asserts nothing about what the guard does. It runs on the agent VM as root
(local lane), since the count belongs to the kernel that verifies.

Build the baseline object on the host and put it on the agent VM:

```bash
git worktree add /tmp/tamper-baseline 33c5e585^
(cd /tmp/tamper-baseline && cargo xtask ebpf-build)
mkdir -p /tmp/tamper-baseline-objects
cp /tmp/tamper-baseline/target/bpfel-unknown-none/release/lsm-tamper-guard /tmp/tamper-baseline-objects/
git rev-parse 33c5e585^ > /tmp/tamper-baseline-objects/COMMIT
cd tests/integration/vagrant
vagrant upload /tmp/tamper-baseline-objects /var/tmp/ebpfsentinel-tamper-guard-baseline agent
git worktree remove /tmp/tamper-baseline
```

Two loaders can answer, and the criteria read one loader for both trees:
`cargo xtask ebpf-load` (the agent's own loader, preferred) and
`bpftool prog loadall`. The rsync to the VM leaves `target/` out, so the
xtask binary is uploaded where it should be used (`cargo build -p xtask`, then
`vagrant upload ../../../target/debug/xtask /var/tmp/xtask agent`); a binary
built against a newer C library than the VM's will not start there, and
bpftool answers alone. Then:

```bash
timeout 600 vagrant ssh agent -c 'cd /home/vagrant/ebpfsentinel/tests/perf && \
  sudo EBPFSENTINEL_STRICT_SKIPS=1 XTASK_BIN=/var/tmp/xtask bats --timing 11-tamper-guard-verified-insns.bats'
```

`TAMPER_GUARD_BASELINE_DIR` (default
`/var/tmp/ebpfsentinel-tamper-guard-baseline`), `TAMPER_GUARD_CURRENT_DIR`
(default `EBPF_PROGRAM_DIR`, else `/usr/local/lib/ebpfsentinel`, else the
tree's release build), `LOADS` (default 3) and `TAMPER_GUARD_MAX_GROWTH_INSNS`
(default 0) set the run.

### Per-write cost of the TCP transmit timestamps (perf/12)

Runs an iperf3 sender on the agent VM, where `tcp_health.send_latency`
attaches its sock_ops program, to an iperf3 server on the attacker VM, in
three arms (`tcp_health` off; on with `send_latency` off; both on) and two
write profiles (64-byte writes with `TCP_NODELAY`, 128 KiB writes), interleaved
per round. The arms, criteria and limits are written at the top of the suite.
From `../integration/vagrant/`, with a host-side bound:

```bash
timeout 2700 vagrant ssh attacker -c 'cd /home/vagrant/ebpfsentinel/tests/integration && \
  EBPF_2VM_MODE=true AGENT_VM_IP=192.168.56.10 ATTACKER_VM_IP=192.168.56.20 \
  AGENT_CTL_IP=192.168.56.10 AGENT_SSH_KEY=~/.ssh/agent_key \
  EBPFSENTINEL_STRICT_SKIPS=1 bats --timing ../perf/12-tcp-tx-timestamp-cost.bats'
```

`TS_BENCH_SECONDS` (default 15), `TS_BENCH_RUNS` (default 5 rounds),
`TS_SMALL_LEN` (64), `TS_BULK_LEN` (131072), `TS_PORT` (5412) and
`TS_SENDER_CPU` (default `auto`: the agent VM's last CPU; empty to leave the
sender unpinned) set the runs; `TS_SMALL_MIN_TPUT_RATIO`,
`TS_SMALL_MAX_CPU_RATIO`, `TS_BULK_MIN_TPUT_RATIO` and `TS_BULK_MAX_CPU_RATIO`
the bounds. The agent VM needs `iperf3`, `python3` and `bpftool`.
`kernel.bpf_stats_enabled` is set for the run and put back in teardown.

### Where perf/10, perf/11 and perf/12 write

Each writes `/tmp/ebpfsentinel-<name>.json` and
`results/<date>-<name>/` beside the suite (`report.json` and the raw readings
under `raw/`), on the machine bats ran on: the attacker VM for perf/10 and
perf/12, the agent VM for perf/11. `PERF_RESULTS_DIR` moves the second. The
lanes' trees are rsync copies, so bring the directory back to this tree after
the run, for instance from `../integration/vagrant/`:

```bash
vagrant ssh attacker -c 'tar -C /home/vagrant/ebpfsentinel/tests/perf/results -cf - <date>-xdp-frags-pull-cost' \
  | tar -C ../../perf/results -xf -
```

(`agent` in place of `attacker` for perf/11). No figure from these suites is
quoted in [BENCHMARK-RESULTS.md](BENCHMARK-RESULTS.md) until such a run exists.

### XDP to tc handoff through the packet metadata (perf/13)

Decides whether the tc ingress chain should read the parse the XDP program
already made, written in front of the packet with `bpf_xdp_adjust_meta` and
read through `bpf_dynptr_from_skb_meta`, instead of parsing again in its first
program as `pktmeta::resolve` does today. The pass criteria, the arms, why the
fixtures stand for the product and what the suite cannot tell are written at
the top of the suite. It floods the agent VM's `eth1` from the attacker VM, so
it runs on the two-machine lane only, with the agent stopped (it refuses to
attach next to an XDP or tcx program it did not load). On its own, from
`../integration/vagrant/`, with a host-side bound:

```bash
timeout 2700 vagrant ssh attacker -c 'cd /home/vagrant/ebpfsentinel/tests/integration && \
  EBPF_2VM_MODE=true AGENT_VM_IP=192.168.56.10 ATTACKER_VM_IP=192.168.56.20 \
  AGENT_CTL_IP=192.168.56.10 AGENT_SSH_KEY=~/.ssh/agent_key \
  EBPFSENTINEL_STRICT_SKIPS=1 bats --timing ../perf/13-xdp-tc-meta-handoff.bats'
```

or with the other perf suites through `scripts/run-in-2vm.sh --performance`.
`HANDOFF_SECONDS` (default 15, at least 8), `HANDOFF_RUNS` (default 3) and
`HANDOFF_CHAIN` (default 6, the tc programs in the chain) set the runs. The
agent VM needs `clang` (provisioner `bpf-c-toolchain`), `bpftool`, `python3`,
`ethtool` and `iperf3`, and a kernel whose BTF carries
`bpf_dynptr_from_skb_meta`; `fixtures/xdp-tc-meta-handoff/build.sh` builds the
object there from the running kernel's BTF and fetches nothing, borrowing
`fixtures/bpf-qdisc/kfunc-externs.py` where the BTF does not tag its kfuncs.
The facts tests switch `eth1`'s receive VLAN offload on and off and put the
value it had back, add VLAN links on both VMs and a veth pair into a namespace
on the agent VM, and remove them when they end.

Nothing in `fixtures/xdp-tc-meta-handoff/` is part of the agent: no crate loads
it and no release carries it. The suite pins its programs under
`/sys/fs/bpf/hm-handoff`, detaches them by their own descriptors, and removes
the pins in teardown.

The report goes to `results/<date>-xdp-tc-meta-handoff/report.json` beside the
suite, with the build log, and to `/tmp/ebpfsentinel-xdp-tc-meta-handoff.json`,
both on the attacker VM: every run's readings, the probe's counts per cell, the
medians, the four criteria and the decision. The lane's tree is an rsync copy,
so bring the directory back to this tree after the run, for instance
`vagrant ssh attacker -c 'tar -C /home/vagrant/ebpfsentinel/tests/perf/results -cf - <date>-xdp-tc-meta-handoff' | tar -C ../../perf/results -xf -`
from `../integration/vagrant/`.

Methodology (baseline subtraction, 3-run averaging, thresholds) is documented in
[BENCHMARK-RESULTS.md](BENCHMARK-RESULTS.md).

## Per-program cost, off any lane

A suite measures what a packet pays through the whole chain, and the kernel
bills a tail call to whichever program was entered, so no suite here says what
one program costs. That is a separate command, needing root and the built
objects and no VM at all:

```bash
cargo xtask ebpf-build
sudo modprobe -a fou fou6 xfrm_interface     # kfuncs three programs call
sudo target/release/xtask ebpf-cost
```

It loads one object at a time under a pin directory of its own, runs each
program a million times on one 64-byte UDP frame with `BPF_PROG_TEST_RUN`, and
reports the cost twice: with the emptiness gates open and with every gate set.
It is a floor rather than a live figure, since no rule and no configuration are
loaded, and the recorded run is in
[BENCHMARK-RESULTS.md](BENCHMARK-RESULTS.md). It doubles as the cheapest way to
find out whether every program still loads past the verifier.

## Against what buyers already run

The suites above say what the agent costs; this protocol says what it costs
against the tool a buyer would otherwise use for the same feature: iptables
and nftables for the firewall, `hashlimit` and an nftables limit for rate
limiting, IPVS, nftables DNAT and HAProxy for the load balancer. Every
comparison suite follows the rules below, and every result is published, the
ones the agent loses included. Nothing has been measured under it yet.

### Rules every comparison follows

1. **One metric on both sides, read outside the thing measured.** CPU is the
   whole node's, from `/proc/stat` (softirq + sys + user) over the window,
   minus the same window with nothing loaded. Never `bpf_stats`, which exists
   for eBPF alone, and never the agent's own ticks: XDP and netfilter both run
   in softirq, which `measure_cpu_overhead` (utime + stime of one process)
   does not see. Memory is the daemon's cgroup `memory.current` (agent,
   HAProxy; none for netfilter or IPVS, which have no daemon) plus the kernel
   side: the slab delta of `nf_conntrack`, `nf_tables` and `ip_vs_conn` for
   netfilter and IPVS, the maps' `bytes_memlock` for the agent.
2. **Same rules, same traffic, same node, same lane.** The agent runs with the
   compared feature alone: `fixtures/config-perf-firewall-only.yaml`,
   `fixtures/config-perf-ratelimit-only.yaml`, and a load-balancer-only
   fixture; never `config-ebpf-benchmark.yaml`.
3. **A fixed-rate grid.** 10, 50 and 100 % of 1 Gbps, in 1500-byte and in
   64-byte frames, plus the saturation point where the lane reaches it. Rule
   counts 10, 100, 1 000 and 10 000. Traffic that matches the last rule, and
   traffic that matches none.
4. **Competitor configuration from upstream documentation.** Each file sits in
   `fixtures/baselines/` and cites the page it follows. Conntrack is left as
   the distribution ships it, with a second row with it off for the stateless
   cases.
5. **Equivalence before timing.** Each suite first proves that both sides
   drop, pass, limit or balance the same packets; a timing without that proof
   fails the suite.
6. **Raw results committed** under `results/`, the median of three windows,
   with the lane's ceiling measured with nothing loaded on the same day.

### The grid in packets per second

On the wire a frame also costs 8 bytes of preamble and 12 of inter-frame gap.
A 1500-byte packet is a 1518-byte frame (1538 on the wire), a 64-byte frame
84 on the wire; pktgen's `pkt_size` leaves the 4-byte FCS out (1514 and 60).

| share of 1 Gbps | 1500-byte packets | 64-byte frames |
|---:|---:|---:|
| 10 % | 8 127 pps | 148 810 pps |
| 50 % | 40 637 pps | 744 048 pps |
| 100 % | 81 274 pps | 1 488 095 pps |

### The lane, and its ceiling

The two-machine lane is two VMware guests over vmxnet3: the agent VM (4 vCPU)
receives on `eth1`, the attacker VM (4 vCPU under VMware) sends. vmxnet3
reports 10 Gbps, so "1 Gbps" here is the load pktgen offers, paced, not the
speed of a link; a figure is quoted with both. What is known of the ceiling
today: one pktgen thread reached 84 kpps of 64-byte frames with the agent on
(`BENCHMARK-RESULTS.md`), and a single iperf3 TCP flow about 8.3 Gbps with no
agent. Every 64-byte cell of the grid is above anything this lane has carried
so far. The ceiling with nothing loaded is measured with several pktgen
threads at a paced rate before any comparison, and recorded beside the
results; a cell above it is driven to the most the machine sends and records
that rate beside the ceiling, never an extrapolation.

The load balancer runs on the three-machine transit lane: client on the
attacker VM (192.168.56.0/24), balancer on the agent VM, backends on the
192.168.57.0/24 segment. That lane has one backend VM, so the two backends are
two addresses on it.

### The helpers the comparison suites share

In `../integration/lib/`:

- `pktgen_run_paced <duration> <size> <dport> <pps> [threads]` (pktgen
  helpers) offers a cell's rate from several pktgen threads, one transmit
  queue each, paced by pktgen's own `ratep`, and echoes the rate sent; `0`
  sends flat out.
- `measure_lane_ceiling <size> <duration>` sends flat out with nothing loaded
  and records what pktgen sent and what the node's `eth1` received.
- `node_cpu_begin` / `node_cpu_end` and `measure_node_cpu <window>` read the
  node's `/proc/stat` (the agent VM over ssh in two-machine mode) and print
  the cores kept busy in total, user, system and softirq; `node_cpu_minus`
  subtracts the idle window.
- `measure_node_memory [cgroup]` prints a daemon's `memory.current`, the
  netfilter and IPVS slab and the BPF maps' `bytes_memlock`, read before and
  after a side is loaded.
- `probe_verdicts <dst> <port>...` and `assert_same_verdicts` prove both
  sides decided every probe alike before any timing counts.
- `udp_verdict <dport>` sends a short paced UDP run and reads the node's UDP
  counters: pass when nine in ten arrived, drop when one in ten or fewer did.
  Side-neutral, since a packet XDP drops and one netfilter drops never reach
  the UDP layer; the firewall comparison proves its verdicts with it.
- `grid_pps <share> <frame>` and `median3` give a cell's rate and the median
  of its three windows.

### What we expect, written before measuring

Written on 2026-12-09, so the result cannot be read as chosen after the fact:

- **CPU at a fixed rate**: lower for the agent, the gap growing with small
  packets and with the rule count (iptables walks its chain; nftables sets and
  eBPF maps do not).
- **Flood of small packets**: XDP drops before an `sk_buff` exists; this is
  where the gap should be largest, and where 1 Gbps of 64-byte frames
  (1.488 Mpps) can load a 4 vCPU node.
- **Rule update**: one map write against a ruleset reload.
- **Memory: the agent is expected to lose against netfilter.** Firewall only,
  it holds 180 MiB steady (47.5 MB of maps, 120 MB RSS, measured 2026-11-08);
  an nftables ruleset is kernel memory of a few hundred KiB and no daemon.
  Against HAProxy and kube-proxy the gap is narrower. The figure is published
  as measured.

What the code already says, before any run, and what the suites therefore
measure rather than assume:

- **The agent scans some rules too.** `xdp_firewall` puts an exact five-tuple
  rule in a hash (`FW_HASH_5TUPLE`, 65 536 entries), a TCP or UDP port rule
  in a table indexed by protocol and port (`FW_PORT_TABLE`, every port, no
  hash), a CIDR-only rule in an LPM trie (131 072
  per trie), and every other rule (a port range, TCP flags, ICMP, VLAN, MAC,
  DSCP, negation, an alias) in an array it scans in priority order, at most
  4 096 rules (`MAX_FIREWALL_RULES`); a hash-eligible rule placed after an
  array rule is scanned as well. The grid therefore runs two rule shapes:
  **exact** (one destination port per rule) and **ranged** (a source CIDR and
  a port range per rule). At 10 000 ranged rules the agent is past its array
  and refuses the set whole: that cell is written as the agent's limit.
- **A rule change rewrites a bank.** A firewall reload writes the whole other
  bank, hash keys included, then flips one generation word
  (`crates/adapters/src/ebpf/map_manager.rs`): changing one rule among N costs
  N writes and a flip, not one write. The update test times that, against
  `nft add rule` / `nft add element` and `iptables-restore`.
- **A source gets one rate-limit bucket per CPU.** `RL_BUCKETS` is a per-CPU
  LRU hash keyed by tenant and source (kept so, `DECISIONS` 2026-11-08), so a
  source whose flows land on several receive queues is allowed up to one
  bucket per CPU; `hashlimit` and an nftables dynamic set hold one shared
  bucket per source. Accuracy is measured with one flow per source and with
  one source spread over flows; the second may be a loss, published as one.
  The agent's bucket also reads the coarse clock (`bpf_ktime_get_coarse_ns`).
- **The firewall defaults to alert.** With no `mode`, a `deny` rule passes the
  packet and raises an alert (`firewall.mode: alert`); every comparison runs
  `mode: block`. `config-perf-firewall-only.yaml` sets no mode today.

### Equivalence, feature by feature

What one agent rule is written as on the other side. "None" means no
counterpart: the row is published as such and is not timed.

**Firewall** (`xdp_firewall`; iptables with the nft backend and legacy; an
nftables rule list; nftables sets)

| agent | iptables | nftables rule list | nftables set |
|---|---|---|---|
| `action: deny` (`mode: block`) | `-j DROP` | `drop` | `drop` on the rule naming the set |
| `action: allow` | `-j ACCEPT` | `accept` | `accept` |
| `action: reject` | `-j REJECT --reject-with tcp-reset`, `icmp-port-unreachable` for UDP | `reject with tcp reset`, `reject with icmp type port-unreachable` | same, on the rule naming the set |
| `action: log` (passes and reports; evaluation stops) | `-j LOG` continues to the next rule, so `LOG` then `ACCEPT` | `log accept` | `log accept` |
| first match by `priority` | chain order | rule order | one lookup |
| `protocol: tcp`, `dst_port: N` | `-p tcp --dport N` | `tcp dport N` | `tcp dport @ports` |
| `dst_port: a-b` | `--dport a:b` | `tcp dport a-b` | interval set |
| `src_ip: CIDR` alone | `-s CIDR` | `ip saddr CIDR` | `ip saddr @nets`, interval set |
| exact five-tuple | `-s -d -p --sport --dport` | the same five matches | concatenation `ip saddr . ip daddr . tcp sport . tcp dport` |
| source CIDR and port range | `-s CIDR -p tcp --dport a:b` | `ip saddr CIDR tcp dport a-b` | concatenated interval set `ip saddr . tcp dport` |
| `negate_src` | `! -s CIDR` | `ip saddr != CIDR` | `ip saddr != @nets` |
| `ct_states` | `-m conntrack --ctstate` | `ct state` | `ct state` |
| `tcp_flags: S/SA` | `--tcp-flags SYN,ACK SYN` | `tcp flags & (syn \| ack) == syn` | same |
| `icmp_type`, `icmp_code` | `-p icmp --icmp-type t/c` | `icmp type`, `icmp code` | same |
| `src_mac` | `-m mac --mac-source` | `ether saddr` | `ether saddr @macs` |
| `dscp_match` | `-m dscp --dscp N` | `ip dscp N` | same |
| `dscp_mark` | `-t mangle -j DSCP --set-dscp N`, another table | `ip dscp set N` | same |
| `vlan_id` on the parent interface | none: the rule goes on the VLAN sub-interface (`-i eth1.N`) | none in the `inet` family, same as iptables | none |
| `max_states` | `-m connlimit --connlimit-above N --connlimit-mask 0` | `ct count over N` | none |
| `schedule` | `-m time` | `meta hour`, `meta day` | none |
| tenant, zone, interface group | none | none | none |

**Rate limiting** (`xdp_ratelimit` per source; `hashlimit`; an nftables
dynamic set with `limit`)

| agent | iptables | nftables |
|---|---|---|
| `default_rate: R`, `default_burst: B`, `token_bucket`, per source | `-m hashlimit --hashlimit-mode srcip --hashlimit-above R/sec --hashlimit-burst B -j DROP` | `update @rl { ip saddr limit rate over R/second burst B packets } drop` (`meter` is the older spelling) |
| a rule for one exact source | the same with `-s ADDR` | the same with `ip saddr ADDR` |
| one bucket per source per CPU | one bucket per source | one bucket per source |
| `fixed_window`, `sliding_window`, `leaky_bucket` | none | none |
| a country tier (source LPM) | none | none |
| SYN flood, per-source limit | the same `hashlimit` rule | the same dynamic set |

**Load balancer** (`xdp_loadbalancer`; IPVS through `ipvsadm`; nftables DNAT
as kube-proxy's `nftables` mode writes it; HAProxy `mode tcp`)

| agent | IPVS | nftables DNAT | HAProxy `mode tcp` |
|---|---|---|---|
| `mode: dnat` (destination rewritten, source kept, replies route back through the balancer) | `-m` (masquerading) | `dnat to`, without the masquerade kube-proxy adds for some traffic: the row says so | none: a full proxy with two TCP connections, the backend sees HAProxy's address |
| `mode: l2dsr` (destination MAC only, backends reply direct) | `-g` (direct routing) | none | none |
| `algorithm: round_robin` | `-s rr` | `numgen inc mod N` | `balance roundrobin` |
| `algorithm: weighted` | `-s wrr` | `numgen inc mod W` over weighted ranges | `balance roundrobin` with `weight` |
| `algorithm: ip_hash` | `-s sh` | `jhash ip saddr mod N` | `balance source` |
| `algorithm: least_conn` | `-s lc` | none | `balance leastconn` |
| `algorithm: maglev` | `-s mh` | none | none (`hash-type consistent` is another ring) |
| none (kube-proxy picks at random) | none | `numgen random mod N`, kube-proxy's own choice | `balance random` |
| `protocol: tls_passthrough` | TCP service | TCP DNAT | `mode tcp` |
| health checks | none in IPVS (keepalived, not compared) | none | `check` |
| L4 only | L4 only | L4 only | L7 capable, stated beside its row |

## Notes

- These are **nightly** in CI (heavy); they are not part of the fast PR lane.
- 3VM-lane suites (forwarded NAT / LB perf) need the transit topology - see
  `../integration/vagrant/` and the per-suite headers.
- Numbers are environment-sensitive (vCPU, NIC, nesting). Thresholds are set with
  headroom; treat absolute figures as indicative, regressions as the signal.
