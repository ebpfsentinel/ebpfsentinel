# Measured results

What a run of a suite in `tests/perf/` actually produced, on a named host, on
a named day. A figure quoted anywhere else in this repository - the docs, the
website's feature matrix, a deck - comes from a file here, and a file here is
the output of the suite rather than a number somebody typed.

Nothing in this directory is a target. A guest with four vCPUs is not a
production node, and the suite says so in its own output: the bounds it
asserts are what the lane can hold, not what the product promises.

## `2026-12-19-enterprise-memory-footprint.json`

`tests/perf/measure-footprint.sh --launch enterprise-token` on the agent VM of
`tests/integration/vagrant`, kernel 7.0.0-44-generic, 4 vCPUs, 3.8 GiB, after
the load balancer's tables were sized from the configuration. Three starts of
the every-feature fixture with the perf lane's enterprise block appended, and
three with the load balancer off, each in a systemd service of its own and read
30 s after it was ready.

**What to quote.** With every feature enabled the enterprise agent over a BPF
token settles at 369 MiB and peaks at 437 MiB while it loads its 104 programs;
its maps lock 182.5 MB. With the load balancer off it settles at 343 MiB and
peaks at the same 437 MiB.

## `2026-12-16-firewall-saturation.json`, `2026-12-16-firewall-saturation-one-source-interleaved.json`

`tests/perf/17-firewall-saturation.bats` on the local lane, agent VM kernel
7.0.0-44-generic, 4 vCPUs, vmxnet3: a flood the receive side cannot keep up
with, dropped by 1000 or 10000 deny rules, from many sources or one. The
measure is the rate the node absorbs and the softirq it spends; core per
Mpps is `softirq_share * 4 / (rx_pps / 1e6)`.

**What to quote.** Many sources: the agent absorbs 5.14 Mpps at 1000 rules
and 5.33 at 10000 (0.41 and 0.39 core per Mpps), the nftables set 4.48 and
4.37 (0.52 and 0.54), iptables 0.23 and 0.02, an nftables list 0.11 and
0.01. One source, three rounds in alternating order in the second file: the
agent 5.44 to 5.57 Mpps at 1000 rules and 5.38 to 5.54 at 10000 (0.38 to
0.39 core per Mpps), the nftables set 4.53 to 5.39 and 4.47 to 5.41 (0.43 to
0.52). The agent leads five of the six pairs; the sixth reads 5.38 against
5.41.

**What to read with it.** The first file's one-source cells (4.31 and 3.99
Mpps for the agent) were taken before the second file and lost to the set;
the interleaved rounds are the comparison, the laptop host under the VMs
moves a lane by up to 20 percent between runs.

## `2026-12-16-firewall-fixed-rate.json`

`tests/perf/14-baseline-firewall.bats` on the two-machine lane, the attacker
VM sending to the agent VM: 10, 1000 and 10000 exact rules, traffic on the
last rule and on no rule, 64 and 1518 byte frames, offered at the lane's
ceiling. That ceiling is low, 50 to 56 thousand packets a second, so the file
reads the CPU a side spends at one rate rather than how far it goes; the
flood suites above answer that.

**What to quote.** The CPU the agent VM spends follows the rule count only
for the iptables chain: 0.03 to 0.04 core at 10 rules, 0.27 to 0.73 at 1000
and 10000. The agent stays between 0.05 and 0.09 core at every count, the
nftables set between 0.02 and 0.04: both look a rule up in a table, so a
thousand times more rules costs them nothing measurable. At this rate the
set spends less than the agent; the gap closes and reverses under the flood
of `2026-12-16-firewall-saturation.json`, where the agent's per packet cost
is the lower of the two. Every side dropped the last rule's traffic and
passed the unmatched before it was timed.

**What failed.** Three agent cells sent well under the ceiling (6265, 29351
and 30275 packets a second): the rate is read at the sender, whose NAT
interface dropped its carrier during those windows, so they say nothing
about the agent. The helper that reaches the agent VM retries a connection
lost that way instead of failing the run.

## `2026-12-16-ratelimit-saturation.json`

`tests/perf/18-ratelimit-saturation.bats` on the local lane, same VM: 250
sources each held to 1000 packets a second, flooding together. The agent
absorbs 4.34 Mpps at 0.53 core per Mpps, an nftables dynamic set 3.24 at
0.85, iptables `hashlimit` 2.88 at 0.87; every side passes the same 4.43
million packets, the limit holds on all three.

## `2026-12-16-loadbalancer-baseline.json`, `2026-12-16-loadbalancer-program-cost.json`

`tests/perf/16-baseline-loadbalancer.bats` on the three-machine lane, client,
agent and backend VMs, traffic in transit through the agent. The first file
holds every side, the second the agent alone with the cost of each eBPF
program over one more single-stream window (`bpf_stats`).

**What to quote.** New connections a second through the VIP, median of three
windows: agent 5231 (p99 28 ms, 1.14 cores), IPVS 5150 (31 ms), nftables
DNAT 4962 (37 ms), HAProxy 5072 (44 ms, 3.20 cores). Kept connections: agent
23773 (p99 7.2 ms), nftables DNAT 24960 (8.3 ms), IPVS 22069 (10.4 ms),
HAProxy 20696 (10.7 ms). One TCP stream: IPVS 1.92 Gbps, nftables DNAT 1.72,
HAProxy 1.54, the agent 1.47, IPVS with GRO and TSO off 0.42. A second full
run the same day put the agent first on one stream (1.73 against 1.62 for
IPVS) and behind on new connections (4579 against 4968): between runs the
sides trade places, the lane spreads them by 10 to 15 percent.

**What bounds it.** On one stream the node spends 1.05 cores of softirq for
about 136,000 packets a second, 7.7 microseconds a packet; the XDP chain
runs 603 ns of it and every eBPF program together under 10 percent of the
window. The rest is the virtual NIC handing XDP one frame at a time, where
the kernel sides forward GRO aggregates. The lane itself carries 2.1 Gbps on
one stream straight to the backend and 0.8 Gbps on eight, so it cannot show
a balancer above that.

**What failed.** In the first file the CPU of nftables DNAT on kept
connections and of IPVS without offload on new connections read -1471 and
-1500 cores: a `/proc/stat` reading lost over ssh while the lab NIC dropped
its carrier, subtracted as zeros. The helper now retries the reading and
fails the window rather than record one; those two cells are not figures.
The program-cost file's new-connection cell (527 a second, p99 158 ms) did
not reproduce: the rerun read 4071 against a direct ceiling of 5327 in the
same run.

## `2026-11-25-xdp-frags-pull-cost.json`

`tests/perf/10-xdp-frags-pull-cost.bats` on the two-machine lane, agent VM
kernel 7.0.0-44-generic, 4 vCPUs, vmxnet3: driver mode at 1500 bytes, generic
(SKB) mode at a 9000-byte MTU, where the driver refuses native and auto
attach (EOPNOTSUPP) and the agent falls back to generic for both trees. The
baseline is the XDP objects built before every program declared multi-buffer
frames; `wire` holds three interleaved pktgen pairs per tree and MTU,
`testrun` 2000 timed `BPF_PROG_TEST_RUN` calls per frame layout on the
attached `xdp_firewall`.

**What to quote.** The pull fires on every frame whose headers fall past the
first buffer (`pulled_in_prog` 2200 of 2200 runs, and the agent's own
`frags_pulled` reads 2200 too) and adds 21 ns at the median: 145 ns for a
9000-byte frame with a 34-byte first buffer against 124 ns for the same frame
laid out whole, which the baseline runs in 127 ns. A 1500-byte test run takes
111 ns against 110. On the wire at 1500 bytes the firewall runs in 359 ns per
packet against 344, 71.8 kpps against 72.5, inside the bounds.

**What failed.** `wire_jumbo_ns`: in generic mode at 9000 bytes the current
objects median 342 ns per packet against 320 for the baseline, 1.8 ns over
the bound (baseline x 1.05 + 5 = 340.6); the rate holds (62.9 kpps against
64.2, inside 0.95). Generic mode hands XDP a linear skb, so the pull never
runs on the wire (`frags_pulled` null) and the same frame through test run
shows no gap (124 against 127 ns); the baseline's three pairs spread from 309
to 340 ns, wider than the gap. Left as measured, not loosened: a rerun on
the same lane says whether it holds. The previous run of the same day,
before the generic fallback, had no jumbo figure at all, and at 1500 bytes
read 381 ns against 391, the other way round.

## `2026-11-25-xdp-tc-meta-handoff.json`

`tests/perf/13-xdp-tc-meta-handoff.bats` on the two-machine lane, agent VM
kernel 7.0.0-44-generic, 4 vCPUs, vmxnet3 in driver mode, three runs of 15 s
per arm and profile. Four arms hand the XDP parse to tc: `A-cb` (what ships:
the first tc program parses and writes `skb->cb`), `B-dynptr` (XDP writes a
record in the packet's metadata, tc reads it through
`bpf_dynptr_from_skb_meta`), `B-dynptr-all` (every tc program reads it) and
`B-datameta` (tc reads it through `data_meta`). `facts` holds which driver,
mode and VLAN layout lets the record reach tc, `medians` the cost per wire
packet, `criteria` the decision.

**What to quote.** `skb->cb` stays. On vmxnet3 in driver mode the driver
refuses the metadata write on every packet (`xdp_meta_refused` equals
`xdp_runs`), so no record ever reaches tc and the parse cannot be done once;
the record does reach tc in generic mode and on veth. Where it reaches, it is
not cheaper: per wire packet `A-cb` 494 ns at 64-byte UDP against 513 ns for
`B-dynptr` and 503 ns for `B-datameta`, the XDP side 80 against 93 ns. XDP sees
an offset before the VLAN tag is stripped and tc after, so a record carries
offsets tc has to shift.

## `2026-11-25-tcp-tx-timestamp-cost.json`

`tests/perf/12-tcp-tx-timestamp-cost.bats` on the two-machine lane, agent VM
kernel 7.0.0-44-generic, one iperf3 connection from the agent VM, five rounds
of 15 s per arm and profile, interleaved. Arms: `none` (no agent), `off` (the
agent with `tcp_health.send_latency: false`), `on` (timestamps on every
write). Profiles: `small` (64-byte writes, `TCP_NODELAY`) and `bulk`
(128 KiB writes).

**What to quote.** The `sock_ops` program costs 380 ns per run and 1.21 runs
per small write, 461 ns per write against 21.9 us of sender time per write
(2.1 %); for 128 KiB writes 567 ns per run, 736 ns per write against 239 us
(0.3 %). The throughput criteria failed and cannot be read on this lane: small
writes moved between 17 and 315 Mb/s from one round to the next in every arm,
and `off` missed its bound against `none` in bulk although neither runs the
program. The per-write cost is the figure; the throughput medians are not.

## `2026-11-25-tamper-guard-verified-insns.json`

`tests/perf/11-tamper-guard-verified-insns.bats` on the agent VM, kernel
7.0.0-44-generic with `bpf` in the active LSMs, three loads per tree, counted
by `cargo xtask` (bpftool could not load either object on its own, `status`
says why). Baseline: commit `8b09989`, the last one before the guard compared
cgroup file names with `bpf_strcmp`.

**What to quote.** `tamper_guard_file_open` goes from 8909 to 6779 verified
instructions (2130 fewer); the four other programs of the object are
unchanged. Identical on all three loads.

## `2026-11-25-bpf-qdisc-vs-edt-fq.json`

`tests/perf/09-bpf-qdisc-vs-edt-fq.bats` on the two-machine lane of
`tests/integration/vagrant`, agent VM kernel 7.0.0-44-generic, 4 vCPUs, seven
profiles, three runs of 20 s each per arm. Three arms on the same traffic:
`edt-fq` (tc-qos writes a departure time per cgroup, `sch_fq` serves it, what
ships), `edt-bpf-fq` (the same departure times served by the kernel's
`bpf_fq` selftest registered as `fq`), `bpf-shaper` (a BPF qdisc shaping by
cgroup itself, tc-qos standing aside). `medians` holds the median run per arm
and profile, `criteria` each BPF arm against `edt-fq`.

**What to quote.** Neither BPF arm holds every criterion, so departure times
served by `sch_fq` stay. Kernel time per packet against `edt-fq`: `edt-bpf-fq`
3.6 times at 100 Mbit/s with eight flows (18.5 against 5.1 us) and 4.3 times at
1 Gbit/s (8.8 against 2.1 us); `bpf-shaper` 3.5 and 4.1 times. Under eight
shaped flows the ping outside the shaped cgroup rose to a p99 of 40.8 ms with
`edt-bpf-fq`, against 1.21 ms with `edt-fq`. At 8 and 100 Mbit/s and in the
pair, `bpf-shaper` holds each cgroup 4.4 to 4.6 points under its rate where
`edt-fq` stays within 1.3. Both BPF
arms keep the unshaped throughput, the fairness between flows and the
overload rate of `edt-fq`.

## `2026-11-08-memory-footprint.json`

`tests/perf/measure-footprint.sh` on the agent VM of `tests/integration/vagrant`,
kernel 7.0.0-42-generic, 3.9 GB, at 4 vCPUs and again at 8, possible CPUs
equal to online both times. Three starts of each configuration under each
launch (the OSS agent under the warden over a BPF token, the enterprise agent
the same way and as root with capabilities), each start in a systemd service
of its own and read 30 s after it was ready. `starts` carries every start's
map memory, RSS, steady `memory.current`, its `kernel` and `percpu` lines and
`memory.peak`; `charge_probe` is one more start per case with the node's
`/proc/meminfo` and every cgroup's `memory.stat` read before and after;
`oss_all_maps_by_cpus` lists every map of the every-feature start at both CPU
counts. `load_balancer_sized_from_configuration` is the OSS agent at 4 vCPUs
once more, after the load balancer's Maglev and backend tables were sized from
the services configured instead of reserved whole: the same three starts per
configuration, the every-feature fixture again and with the load balancer off.

**What to quote.** With every feature enabled the OSS agent's container sits
at 293 MiB and peaks at 313 MiB while it loads; the enterprise agent over a
BPF token was measured at 429 MiB and 450 MiB before the load balancer's
tables were sized, which took the same 45.5 MB of maps out of both; it was
measured again afterwards, see `2026-12-19-enterprise-memory-footprint.json`. The maps
lock 184 MB on 4 vCPUs and 220 MB on 8, about 9 MB per CPU, all of the growth
in per-CPU maps; the
per-CPU values, about 7.9 MiB per CPU, are charged to no cgroup, so the node
pays them and a container limit does not see them. `BENCHMARK-RESULTS.md`
carries the tables.

## `2026-11-01-mass-encryption-kill-latency.json`

`08-mass-encryption-kill-latency.bats` on the local lane: a tree of 2,000 small
documents in twenty directories encrypted at full speed, five runs by a single
process and five by one forking a worker per directory, with
`mass_encryption.stop` on. `latency_ms` is what the stop alert reports from the
verdict to the last process of the run gone, `files_counted` is the count the
alert carries and `files_lost` is the number of documents renamed to the
encrypted extension on disk once the run is over.

**What to quote.** A single encryptor is stopped every time, about a tenth of a
second after the verdict, having lost 128 to 249 of the 2,000 documents. Twenty
workers writing in parallel finished the whole tree before the verdict in three
runs of five, which the alert reports as `not_stopped` with nothing left to
kill, and most of it in the other two. The count in the alert is a floor, a
third to a half of the files lost, because the watch reads changed paths back
in batches and the alert is written when the verdict is reached.

## `2026-10-30-l7-port-promise.json`

The check comparing a connection's protocol with its port, timed by criterion
in three runs on a developer workstation, kernel 7.0.0-42-generic, i7-1370P,
with a desktop session running. Each run times protocol detection alone on an
SSH banner, then detection plus the check on a connection already judged, then
detection plus the check on the first payload of a new connection to port 443.

| run | detection alone | already judged | new connection |
|---|---|---|---|
| 1 | 51.1 ns | 81.3 ns | 176.9 ns |
| 2 | 49.1 ns | 82.1 ns | 178.2 ns |
| 3 | 49.5 ns | 88.2 ns | 185.5 ns |

**What to quote.** Detection already ran on every L7 payload before the check
existed, so the check itself is the difference: about 30 ns on a payload of a
connection already judged, which is nearly all of them, and about 130 ns on
the first payload of a connection, when it is judged and remembered. The
uncontended lock the dispatch workers share around the table is not in these
figures.

## `2026-10-30-kernel-drops-overhead.json`

The drop counter's tracepoint, timed by the kernel itself, three runs on a
developer workstation, kernel 7.0.0-42-generic, i7-1370P, with a desktop
session running. The agent ran with eBPF loaded through the BPF token and the
warden broker, `kernel_drops` on and everything else off; with
`kernel.bpf_stats_enabled=1`, 200000 UDP datagrams were sent to a closed port
on the loopback, each one dropped by the kernel as `NO_SOCKET`, and
`bpftool prog show name drop_reason_kfree_skb` was read before and after.

| run | drop rate | runs | kernel time | per drop |
|---|---|---|---|---|
| 1 | about 470000/s | 200006 | 10192213 ns | 51.0 ns |
| 2 | about 445000/s | 200006 | 10061844 ns | 50.3 ns |
| 3 | about 450000/s | 200006 | 10622290 ns | 53.1 ns |

Every one of the 200000 drops was counted under its reason and interface, and
none was left uncounted. The six runs beyond the 200000 are the drops the rest
of the host made in the same window.

**What to quote.** The tracepoint costs about 50 ns per packet the kernel
drops, measured at about 450000 drops a second, and nothing on a packet the
kernel delivers: `kfree_skb` fires on a drop and a consumed packet goes through
`consume_skb`, which the counter does not hook. A host dropping 10000 packets
a second spends about half a millisecond of CPU per second in it.

## `2026-10-24-ids-workload-scope.json`

`cargo xtask ebpf-cost`, run twice through `BPF_PROG_TEST_RUN` on a developer
workstation, kernel 7.0.0-38-generic, i7-1370P, with a desktop session running.
The harness installs one IDS rule on the frame's destination port and times the
classifier on four arms: the rule applying to every workload, then the same
rule scoped to a workload with the container link known and the workload in
scope, with the link known and the workload out of scope, and with no container
link and no socket to ask. Event emission is sampled out on every arm, so the
figure is the decision and not the ring buffer.

| run | every workload | scoped, in scope | scoped, out of scope | scoped, no link |
|---|---|---|---|---|
| 1 | 39 ns | 64 ns (+25) | 62 ns (+23) | 59 ns (+20) |
| 2 | 34 ns | 50 ns (+16) | 43 ns (+9) | 43 ns (+9) |

The two tables lock 330016 bytes (`WORKLOAD_LINKS`, 4096 links) and 1444288
bytes (`IDS_WORKLOAD_SCOPE`, 16384 cgroup and rule pairs) as the kernel reports
them in the map's fdinfo, whether or not a rule is scoped.

**What to quote.** A rule scoped to a workload costs two hash lookups more than
one that is not, measured between 9 and 25 ns on a packet the rule's port
already claimed, and nothing at all on a packet no rule claims: the scope is
read only after the pattern lookup hit. It replaces no bitmap, so there is no
ceiling of 31 scopes to quote, and the bound is the scope table's 16384
entries. The spread between the two runs is the workstation, which is why the
range and not a single figure is what this file supports.

## `2026-10-19-attribution-overhead.json`

`07-attribution-overhead.bats`, run twice on an idle Vagrant guest, kernel
7.0.0-28-generic, 4 vCPU, agent `0.0.0-dev` running rootless with eBPF loaded
through the BPF token and the warden broker. All seven attribution hooks
attached on both runs, `attribution_degraded_reason` empty. The JSON is the
second run.

Each arm is 200000 connects or 10000 execs. The arms are interleaved in pairs,
baseline then measured, back to back, seven pairs; the driver and the listener
are pinned to CPUs 2 and 3. The figure kept is the median of the per-pair
differences, so a slow minute costs both arms of a pair the same.

| run | connect baseline | connect delta (median) | per-pair spread | exec baseline | exec delta (median) | per-pair spread |
|---|---|---|---|---|---|---|
| 1 | 13200.8 ns | +823.9 ns | -74.3 to +7850.2 ns | 329399.9 ns | +1546.5 ns | -6139.0 to +4918.6 ns |
| 2 | 12731.0 ns | +803.3 ns | +9.3 to +2261.1 ns | 329422.2 ns | +1407.1 ns | -7747.4 to +8179.5 ns |

**The kernel's own clock is the stable instrument.** With
`kernel.bpf_stats_enabled=1` the kernel times every program run itself, and
`bpftool prog show` reports the total and the count, so the figure does not
depend on the guest's scheduling at all:

| run | attribution, per run | runs per connect | attribution, per connect | process, per run | runs per exec | process, per exec |
|---|---|---|---|---|---|---|
| 1 | 216.3 ns | 7.00 | 1514.2 ns | 10657.9 ns | 2.00 | 21333.9 ns |
| 2 | 194.8 ns | 7.00 | 1363.6 ns | 10712.6 ns | 2.00 | 21443.5 ns |

`runs per connect` of exactly 7.00 is the hooks saying what they are: a loopback
`connect()` runs connect4, post_bind4, the `sock_ops` join and the rest once
each. The two numbers the suite publishes for the same thing disagree on
purpose and the disagreement is the caveat: `bpf_stats` measures from program
entry to program exit including any preemption in between, so it is an upper
bound, while the paired subtraction measures what the caller actually waited
for. Where they differ, the subtraction is the cost to a workload and the
kernel clock is the cost the kernel attributes to the program.

**What to quote.** Socket attribution costs under a microsecond per
`connect()` on this lane, somewhere between the ~800 ns the paired runs
measure and the ~1.4 us the kernel's clock bounds it at. The process table
costs single-digit microseconds per `execve()` by subtraction, bounded at
~21 us by the kernel's clock, against a 330 us baseline; it is paid once per
process start, not per packet and not per connection. Neither is a target: the
bounds the suite asserts are what a four-vCPU guest can hold.

**What was published before.** A run of 2026-10-18 reported six hooks and a
`sock_ops` join refused with `errno 22`, and that was read at the time as a
kernel refusing `bpf_get_socket_cookie` under a tokenized rootless load. It was
not: the loader sent the join as program type 15 rather than 13, so the kernel
loaded it as a different program type and refused the helper that type is not
allowed. The file is gone rather than kept beside this one, because it measured
a defect of ours on a host that does not have the limitation it was used to
describe.
