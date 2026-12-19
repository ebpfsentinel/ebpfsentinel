# Integration Tests

End-to-end test suite for the eBPFsentinel agent. Covers agent lifecycle, REST/gRPC APIs (all domains), eBPF packet processing scenarios, performance benchmarks, Docker/Kubernetes deployments, and host-to-VM network testing.

## Directory Structure

```
tests/integration/
├── Makefile                            # Test orchestration (30+ targets)
├── suites/                             # BATS test suites (01-94)
│   ├── 01-agent-lifecycle.bats
│   ├── 02-rest-api-health.bats
│   ├── ...
│   └── 03-ebpf-map-operation-bench.bats
├── lib/                                # Shared bash helper libraries
│   ├── helpers.bash                    # Core: agent start/stop, HTTP/gRPC wrappers
│   ├── assertions.bash                 # Custom BATS assertions
│   ├── constants.bash                  # Ports, paths, network constants
│   ├── retry.bash                      # Exponential backoff retry
│   ├── ebpf_helpers.bash               # Netns/veth, packet gen, eBPF guards
│   ├── perf_helpers.bash               # iperf3/hping3/hey measurement functions
│   └── vm_helpers.bash                 # Cross-VM overrides for 2-VM topology
├── scripts/                            # Standalone utilities
│   ├── start-agent.sh                  # Launch agent in background
│   ├── stop-agent.sh                   # Graceful agent shutdown
│   ├── wait-for-agent.sh              # Poll /healthz
│   ├── wait-for-ready.sh              # Poll /readyz (eBPF loaded)
│   ├── generate-certs.sh               # Self-signed CA + server cert
│   ├── generate-jwt-keys.sh            # RSA keypair + test JWT tokens
│   ├── run-in-vm.sh                    # Main test runner (suite discovery)
│   ├── run-in-2vm.sh                   # 2-VM test runner (attacker -> agent)
│   ├── run-ebpf-docker.sh              # eBPF tests in privileged Docker
│   ├── push-docker-image.sh            # Build + stream Docker image to agent VM
│   ├── perf-test-docker.sh             # Intra-VM performance tests
│   ├── perf-test-vagrant.sh            # Binary vs Docker comparison (intra-VM)
│   ├── perf-test-host-to-vm.sh         # Host-to-VM perf over VirtualBox
│   └── vm-measure-resources.sh         # CPU/RSS sampling helper (runs in VM)
├── fixtures/                           # Config templates + test data
│   ├── config-minimal.yaml
│   ├── config-full.yaml
│   ├── config-docker-test.yaml         # Docker smoke test config
│   ├── config-docker-perf.yaml         # Docker overhead/stress test config
│   ├── config-ebpf-*.yaml              # eBPF scenario configs
│   ├── config-perf-*.yaml              # Performance test configs
│   ├── docker-compose-test.yml         # Docker smoke test compose
│   ├── docker-compose-perf.yml         # Docker overhead test compose
│   ├── health.proto                    # gRPC health check proto
│   └── k8s/                            # Kubernetes manifests (DaemonSet)
└── vagrant/                            # VM-based test environment
    ├── Vagrantfile                     # 2-VM definition (agent + attacker)
    └── provision/
        ├── setup.sh                    # Legacy single-VM provisioner
        ├── setup-agent.sh              # Agent VM: build/install agent, certs, iperf3
        ├── setup-attacker.sh           # Attacker VM: SSH keys, test tools, env vars
        └── teardown.sh                 # Cleanup
```

## Quick Start

```bash
# Run all suites locally (agent binary must be pre-built)
make test

# Run a single suite
make test-suite SUITE=01-agent-lifecycle

# Run eBPF scenario tests (requires root + kernel >= 6.18)
make test-ebpf-scenarios

# Quick performance test
make test-perf-docker-quick

# Host-to-VM performance test over VirtualBox private network
make test-perf-host-to-vm-quick
```

## Test Suites

### Functional Tests (suites 01-10, 16-17)

Run without root. Require the agent binary built (`cargo build --release`).

| Suite                    | Tests | What it covers                                                                                                                                                                   |
| ------------------------ | ----: | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **01-agent-lifecycle**   |     7 | Startup, graceful shutdown, SIGHUP reload, invalid config rejection, PID file management                                                                                         |
| **02-rest-api-health**   |     6 | `/healthz`, `/readyz`, `/metrics` (Prometheus), system metrics (CPU/memory/uptime)                                                                                               |
| **03-rest-api-firewall** |     8 | Firewall rule CRUD via REST: create, read, update, delete, priority ordering, bulk operations                                                                                    |
| **04-rest-api-domains**  |    23 | Domain-specific REST APIs: IPS blacklist, rate limit config, threat intel feeds, alerting routes, L7 inspection, DNS cache/blocklist, domain reputation |
| **05-grpc-streaming**    |     4 | gRPC health check, server reflection, event streaming subscription                                                                                                               |
| **06-ebpf-programs**     |     3 | eBPF program loading and attachment to a veth interface (requires kernel >= 6.18)                                                                                                |
| **07-authentication**    |    11 | JWT RS256 validation, OIDC JWKS endpoint, API key auth, role-based access control (admin/operator/viewer), token expiry, composite auth                                          |
| **08-tls**               |     5 | HTTPS termination on port 8443, gRPC over TLS, self-signed certificate validation, mTLS                                                                                         |
| **09-docker**            |    11 | Docker image build, compose deployment, healthz, baseline/Docker TCP throughput, ICMP latency, RSS/CPU overhead, API latency under load, memory stability, clean shutdown         |
| **10-kubernetes**        |     5 | Minikube DaemonSet deployment, ConfigMap injection, RBAC, pod health (VM-only)                                                                                                   |
| **15-rest-api-ddos**     |     9 | DDoS protection: status, attacks, history, policy CRUD, validation (invalid type, zero threshold, nonexistent delete)                                                            |
| **16-rest-api-extended** |    39 | Extended domains: IDS, DLP, conntrack, NAT, routing, aliases, LB (CRUD + validation), operations (config writes, start-up validation, restart-pending blocks, masked-secret round trip, eBPF status, reload), IPS domain-blocks |

### eBPF Scenario Tests (suites 11-14, 18-24)

Require **root** and **kernel >= 6.18**. Use isolated network namespaces with veth pairs (10.200.0.0/24) to test real eBPF packet processing. In 2-VM mode, root is not required locally.

| Suite                              | Tests | What it covers                                                                                                                                    |
| ---------------------------------- | ----: | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| **11-ebpf-firewall-scenarios**     |     9 | Packet matching: source/dest CIDR, port ranges, protocol filters, priority-based rule ordering, default policy (pass/deny), IPv6, VLAN tagging    |
| **12-ebpf-ids-scenarios**          |     6 | Intrusion detection: reverse shell detection (port 4444), SSH brute-force threshold alerts, alert deduplication, REST alert notification pipeline |
| **13-ebpf-ips-scenarios**          |     6 | Intrusion prevention: auto-blacklist after threshold, dynamic rule injection, whitelist bypass for trusted subnets, blacklist expiry, TTL         |
| **14-ebpf-ratelimit-scenarios**    |     5 | Token bucket rate limiting: per-rule rate enforcement, ICMP/TCP/UDP rate control, burst handling, global vs per-source tracking                   |
| **17-ebpf-threatintel-scenarios**  |     5 | Threat intel: TC program attachment, status/feeds/IOC API access, metrics counters                                                                |
| **18-ebpf-conntrack-scenarios**    |     6 | Connection tracking: TC program attachment, connection table population, connection count, flush, metrics                                         |
| **19-ebpf-dns-scenarios**          |     6 | DNS intelligence: TC program attachment, cache/stats/blocklist API, cache flush, UDP:53 packet observation                                       |
| **20-ebpf-loadbalancer-scenarios** |     7 | Load balancer: XDP program attachment, service CRUD with eBPF map sync, backend detail, service deletion, metrics                                |
| **21-ebpf-nat-scenarios**          |    15 | NAT: TC ingress/egress program attachment, status/rules API, conntrack co-dependency, metrics, NPTv6 CRUD, UDP and TCP redirect round trips      |
| **22-ebpf-ddos-scenarios**         |     8 | DDoS/scrub: TC scrub program attachment, policy loading, ICMP/SYN flood detection, attack history, metrics                                       |
| **23-ebpf-scrub-scenarios**        |     5 | Packet scrub: program attachment, metrics increment, fragmented packet handling, API access                                                      |

### End-to-End & Advanced Tests (suites 24-28)

Require **root** and **kernel >= 6.18** (or 2-VM mode).

| Suite                          | Tests | What it covers                                                                                                |
| ------------------------------ | ----: | ------------------------------------------------------------------------------------------------------------- |
| **24-packet-accountability**   |     6 | Firewall packet counters: total_seen increments, total_seen >= passed + dropped, UDP/TCP delta accuracy       |
| **25-alert-end-to-end**        |     7 | Alert pipeline: IDS alert generation, REST query, source/destination fields, count increment, false positive   |
| **26-hot-reload-rules**        |     8 | Config hot-reload: initial rule count, SIGHUP adds rules, invalid config rollback, agent stays healthy, a rule written through the API kept across a reload beside the file's rules, file wins on a shared id |
| **27-ebpf-dlp-scenarios**      |     5 | DLP: program attachment, configuration API, metrics, pattern loading, mode verification                       |

### Performance & Benchmark Suites (suites 15, 29-30)

Require **root** and **kernel >= 6.18** (or 2-VM mode). Measure agent overhead using iperf3, hping3, and `/proc` sampling.

| Suite                          | Tests | What it covers                                                                                                   |
| ------------------------------ | ----: | ---------------------------------------------------------------------------------------------------------------- |
| **01-performance-benchmark**   |     9 | TCP/UDP throughput, ICMP latency, TCP SYN latency, packets-per-second, CPU/RSS overhead, JSON report generation  |
| **02-ebpf-feature-overhead**   |     8 | Per-feature overhead: baseline, then cumulative (firewall, +IDS, +ratelimit, +threatintel, +all), overhead budget |
| **03-ebpf-map-operation-bench**|    12 | Bulk API latency: firewall rules (100/1K/10K), threatintel IOCs, ratelimit policies, LB backends, DNS blocklist  |

## Coverage Matrix

`coverage-matrix.yaml` is the single source of truth that maps every observable agent surface - each eBPF program, each CLI subcommand, each domain module, each capability of `capabilities.json` - to the bats suite(s) that exercise it. Every operation of `openapi.json` must be requested by a suite with its method and path, which the audit finds by reading the suites themselves (the method from the helper the line calls, `api_get`/`api_status`, `api_post`, `api_put`, `api_patch`, `api_delete`, or from a `curl`'s `-X` or body; a full-line comment requests nothing; a path requested inside a `lib/` helper counts for every suite calling that helper), or be listed under `routes:`, keyed `METHOD /path`, with the suites that build it at run time or the owner of the suite it waits on. The matrix is enforced by `scripts/audit-coverage.sh`, which runs on every PR and fails the build if a new feature or route lands without a row, or a gap without an owner.

**Workflow when adding a feature** (new eBPF program / new CLI subcommand / new domain module):

1. Land the code change.
2. Add a row to `coverage-matrix.yaml` (kind / feature / suites / topology / kernel_min / profile / notes). If the suite doesn't exist yet, use `suites: [TBD]` with an `owner:` naming a key of `owners:` - this is tracked as a gap, rendered as "No suite yet" in the table below, and does not fail CI; a gap without an owner does.
3. Run `tests/integration/scripts/audit-coverage.sh --render` to regenerate the table below.
4. Commit the matrix + README in the same PR as the code change.

**Profiles** (consumed by `.github/workflows/integration.yml`):

- `pr` - runs on the 02:00 UTC schedule and on dispatch (≤30 s/suite p95, ≤15 min total budget). The userspace REST/gRPC suites against the real agent, no root. The name is the lane's history: every lane here boots a guest and starts the agent, so none of them answers a pull request; `ci.yml`, `docker.yml` and `ebpf.yml` do, in minutes.
- `datapath` - runs on the 02:00 UTC schedule and on dispatch, as root on hosted runners inside a guest booting the floor kernel, sharded twelve ways, with the Docker suite 09 beside it. Every single-host suite that loads the programs into a kernel.
- `nightly` - runs on the 02:00 UTC schedule on the self-hosted Vagrant runner. Suites needing a second or third machine, a cluster or the container runtimes VM, plus the soak job. Skipped with a notice until the repository variable `VAGRANT_RUNNER` is `true`.
- `manual` - pinned to no job; a suite there is reached by hand only, and the audit names it.

Per-suite mapping lives in the `suite_profiles:` block of `coverage-matrix.yaml`, keyed by the suite's number whatever its width. `scripts/list-suites-by-profile.sh` fails when a suite on disk has no entry, and the audit gate (`scripts/audit-coverage.sh`) fails when a suite's profile is one no job of `integration.yml` lists, or when the workflow skips suites by number. The workflow reads this block via `scripts/list-suites-by-profile.sh`, so adding a new suite needs **no** workflow edit.

**Lanes** (consumed by the runners below):

- `scripts/run-local-lane.sh` - one machine. The suite runs on the host that runs the agent, and traffic comes out of a network namespace beside it.
- `scripts/run-in-2vm.sh` - the suite runs on the attacker VM and drives an agent on a machine of its own.
- `scripts/run-in-3vm.sh` - the same, with a backend behind the agent so the agent is a transit hop.
- `scripts/run-local-lane.sh` with `EBPFSENTINEL_LANE=runtimes` - one machine again, but the `vagrant-runtimes/` VM, which carries Podman (rootful and rootless), containerd and CRI-O. The container attribution suites written for those runtimes (`lanes: ["runtimes"]`) run there and nowhere else; the agent VM's lane leaves them out and reports `NOT RUN` naming this lane if one is passed to it by number. `make test-runtimes` brings the VM up, syncs the host's release build and runs the lane.

The `lanes` field on each `attack_suites` row names the lanes a suite is written for, and is the one field the three runners select on. It is deliberately not `topology`, which is the fewest machines a suite needs: a suite needing a second machine for its wire assertions can still carry API-surface tests that run on a single one, and a suite can be unrunnable on a lane for a reason of the lane rather than of the product - suite 59 drives TCP/22, which sshd already holds on the machine the two-machine lane reaches over SSH, so seven of its eight tests skipped there while all eight pass on one machine. A suite with no row runs on the local lane, which is every suite below 38.

Running every suite on every lane was the older behaviour and it reported skips that were a fact about the lane rather than about the product: forty-one of the fifty-seven skips a full local run printed were a suite asking for a machine that lane does not have. Passing suite numbers to a runner still overrides the list, which is how a single suite is re-run after a fix.

What scoping cannot remove is a suite written for more than one lane whose individual tests are not: suites 50 and 55 carry both a single-machine probe and a `skip_if_not_3vm` test, so each of those tests runs on exactly one of the three lanes and skips on the others. That is a test needing more machines than the lane has, not a gap: every one of them runs somewhere.

### CI profiles & budget guard

| Trigger | Profile resolved | Jobs that run |
|---|---|---|
| `schedule` (02:00 UTC) | `full` | `pr-suites`, `pr-docker`, `datapath-suites` (12 shards), `nightly-suites` (matrix per suite, each through the runner of its lane), `nightly-soak` (8 h), `lane-issues`. The nightly jobs need a `[self-hosted, linux, vagrant]` runner and the repository variable `VAGRANT_RUNNER=true`; without them `vagrant-runner-missing` prints a notice and they are skipped |
| `workflow_dispatch` profile=`pr`/`datapath`/`nightly`/`full` | as input | the jobs of that lane (`full` runs all three, and the 3-VM transit run) |
| `pull_request`, `push` | none | this workflow does not run: a pull request is answered by `ci.yml`, `docker.yml` and `ebpf.yml` |

**Every lane runs with `EBPFSENTINEL_STRICT_SKIPS=1`**, and the runner scripts default to it too (`EBPFSENTINEL_STRICT_SKIPS=0` downgrades a degraded dev box). A missing tool (`require_tool`), a kernel under the floor (`require_kernel`) or a prerequisite the suite owns fails the suite on a lane that is supposed to provide it; only `env_skip` - a capability the lane genuinely lacks, such as a second machine - still skips. A capability some lanes promise and others cannot is skipped through `lane_skip <claim>`: it skips where the lane's `EBPFSENTINEL_LANE_CLAIMS` does not name the claim and fails where it does (the claims, and the lanes that make them, are listed at the top of `skip-policy.yaml`).

**Another build of the agent** - the suites that start the agent through `start_ebpf_agent` (`lib/ebpf_helpers.bash`) run unchanged against any build that keeps the community agent's command line and API, named through these variables, each defaulting to the community build under `target/`:

| Variable | Default | What it names |
|---|---|---|
| `EBPFSENTINEL_AGENT_BIN` | `target/release/ebpfsentinel-agent` | The agent binary: staged, run, and asked for the warden policy (`warden-policy`) |
| `EBPFSENTINEL_WARDEN_BIN` | `warden` beside `EBPFSENTINEL_AGENT_BIN` | The broker the agent loads its programs through (`prepare-state`, `serve <socket> --policy <file>`) |
| `EBPFSENTINEL_EBPF_DIR` | `target/bpfel-unknown-none/release` | The eBPF objects staged for the agent |
| `EBPFSENTINEL_CONFIG_OVERLAY` | none | A YAML file appended to every configuration `prepare_ebpf_config` writes, with `__INTERFACE__`, `__DATA_DIR__` and `__EBPF_DIR__` substituted: the keys the build reads beyond the community ones (a licence path, a block it arms). It must not repeat a top-level key the fixtures carry |
| `EBPFSENTINEL_AGENT_STOP_HOOK` | none | An executable `stop_ebpf_agent` runs with the agent's API base URL before it signals the agent, for a build that refuses signals while it guards itself |

A program the community agent never arms is asserted where the lane claims it: `tamper-guard` (162) and `connect-redirect` (163), for a lane running a build that arms them. On every other lane those suites assert the community side: the guard reported unarmed, every connect landing where it was dialled.

**`datapath-suites` is provisioned by `scripts/provision-datapath-host.sh`**, the same script the agent VM's `base-packages` provisioner runs, so a tool added for a suite reaches both. The suites then run in a guest booting the floor kernel (below). The in-kernel harness (`ebpf_prog_test_run`, trace side effects, `signal_task`) runs on every pull request in `ebpf.yml`, and fails rather than skips when `EBPFSENTINEL_EBPF_DIR` names a directory without objects.

**The floor guest** - a hosted runner boots a kernel below the agent's floor, so `pr-suites`, `pr-docker` and `datapath-suites` run their suites through `scripts/run-in-floor-vm.sh`, set up by the `.github/actions/floor-vm` action. It boots, under KVM with [virtme-ng](https://github.com/arighi/virtme-ng), the newest kernel.ubuntu.com mainline build of the `floor` release of `kernels.toml`, resolved by `check-kernel-matrix.py --resolve` and cached by build. The guest's root is the runner's own filesystem, read through tmpfs overlays, so what the job installed and built on the runner (bats, grpcurl, the provisioned tools, the agent build, the eBPF objects, certificates and keys) is what the suites find; the workspace, `$RUNNER_TEMP` and the exchange directory are written through. The guest boots with `lsm=lockdown,landlock,yama,apparmor,ima,evm,bpf`, the agent VM's list (`FLOOR_VM_LSM` overrides it), so the datapath lane claims `bpf-lsm` and the suites resting on the BPF LSM run there under strict skips. vng's own init is PID 1, so there is no systemd and no AppArmor policy is loaded: a suite needing a unit makes the cgroup systemd would have made (92 does for its scope). Before the command runs, the guest checks its kernel against the floor and fails with that reason if it is under it, mounts securityfs and fails if a module of the asked list is not active, mounts bpffs, loads the kfunc modules, applies the provisioned sysctls and lends the runner's bpftool to the booted release. `--docker` starts a dockerd of its own on a scratch disk and loads `images.tar` from the exchange directory (how `pr-docker` hands over the image it built), `--iperf3-server` starts the daemon `provision-datapath-host.sh` enables as a unit, since the guest has no systemd, and `--collect` copies files the guest wrote under its own `/tmp` out to the exchange directory (the agent logs of `/tmp/ebpfsentinel-artifacts`). The operator's kind jobs use the same script. To try it on a workstation with KVM:

```bash
tests/integration/scripts/run-in-floor-vm.sh setup
tests/integration/scripts/run-in-floor-vm.sh run -- uname -r
```

**Budget guard** - the `pr-suites` job records its start epoch and asserts wall-clock ≤ `PR_BUDGET_MINUTES` (default 15) before exiting. Exceeding the budget fails the run rather than silently growing.

**Soak job** - `nightly-soak` invokes `scripts/perf-test-host-to-vm.sh --soak-duration N`. On a schedule run, `N` defaults to **28800 s (8 h)**; `workflow_dispatch` accepts a `soak_duration_secs` override. The script asserts RSS growth < `THRESH_SOAK_RSS_GROWTH` (10 % short, scaled for long runs) **and** FD-count growth < `THRESH_SOAK_FD_GROWTH` (25 % over 8 h). Reports are archived as the `nightly-soak-report` artifact for 30 days.

**Lane issues** - on a scheduled run, `lane-issues` keeps one issue per lane (`scheduled lane failing: integration pr`, `... datapath`, `... nightly`, label `ci-lane`) through `.github/actions/lane-issue`: a failed or cancelled lane opens its issue, or comments on it with the jobs that failed; a lane that passes closes it; a lane skipped this time leaves it as it is. `nightly-watch` fails the run when the Vagrant runner is declared but none of its jobs started within the hour.

<!-- coverage:start -->
<!-- AUTO-GENERATED by tests/integration/scripts/audit-coverage.sh --render. Do not edit by hand. -->

_Generated from `coverage-matrix.yaml`. Run `scripts/audit-coverage.sh --render` after adding/removing a feature._

#### eBPF programs (32)

| Feature | Suites | Topology | Kernel | Profile | Notes |
|---|---|---|---|---|---|
| `cgroup-attribution` | 161, 67, perf/07 | none | 6.18 | datapath | Socket hooks naming the cgroup and the process behind a connection. 161 places the same client in two cgroups created after the agent started and reads each TCP connection and UDP datagram back from /api/v1/conntrack/connections with the inode of its own cgroup as workload.cgroup and its pid, and holds a burst of datagrams through one socket to a handful of identity writes rather than one per datagram; loaded on its defaults in 67, connect() cost with and without it measured in perf/07 |
| `cgroup-clusterip` | 160, ebpfsentinel-operator/coexistence/03 | k8s | 6.18 | nightly | Resolves the Service cluster addresses of opted-in pods at connect4/connect6, and at sendmsg4/sendmsg6 for a datagram sent on an unconnected UDP socket, and answers with the cluster address at getpeername and recvmsg. 160 installs the OSS chart on a minikube node with clusterIp naming one pod by label and a Service kube-proxy is told to leave alone (service.kubernetes.io/service-proxy-name): the opted-in client lands on the backend through the cluster address and a Service port other than the backend's while translated rises, and a bystander dialling the same address reaches nothing; an opted-in musl resolver, which sends with sendto() and checks the reply's source, gets its answer through a UDP Service and a bystander with the same resolver gets none. The operator's coexistence suite 03-clusterip.bats asserts it beside Cilium and Calico on kind |
| `cgroup-connect-redirect` | 163, ebpfsentinel-enterprise/27 | none | 6.18 | datapath | Steers the TCP connections of selected cgroups to a local listener at connect4/connect6. 163 reads where a connect lands at the server it dialled: on a lane claiming connect-redirect (one running a build that arms it, EBPFSENTINEL_AGENT_BIN) the selected cgroup's marker never reaches the server while the bystander's does; on every other lane the community agent never attaches it and both reach it. ebpfsentinel-enterprise/tests/integration/suites/27-enterprise-tls-redirect.bats proves the same landing by the certificate the listener hands back |
| `cgroup-workload-firewall` | 67, 70, 92, 98 | 2vm | 6.18 | datapath | Workload rules decided at connect/sendmsg/bind; suite 70 refuses a connect by the executable of the direct parent and of any ancestor, read from the live chain of parents |
| `lsm-bpf-guard` | 88 | none | 6.18 | datapath | No task but the agent and its warden opens the agent's maps for writing or its links at all, at the bpf and bpf_map hooks; 88 has a detach of the agent's link and a write to one of its maps refused with the BPF LSM active, which the agent VM's boot line now sets |
| `lsm-bpf-load-guard` | 157, 158 | none | 6.18 | datapath | Loaded by the warden, as root and without a token, before it hands the token over: every load made through a BPF token passes only signed against the warden's keyring. 157 has an unsigned token load refused with a permission error and a signed one loaded where the BPF LSM is active and the kernel verifies signatures, the posture reading enforced while it holds, and with the warden given no guard object the same signed loads passing and the posture saying verified but not enforced, naming the missing condition. 158 reads the guard attached and the posture enforced on a kernel booted with lockdown=confidentiality, where the agent's own programs that read kernel memory are refused |
| `lsm-exec-digest` | 154 | none | 6.18 | datapath | The executable's SHA-256 taken from IMA's hash at bprm_committed_creds and kept against device and inode, dropped at file_open for writing and at path_truncate: 154 reads the process table's digest against sha256sum, a second exec answered from the entry and an append dropping it. Needs the BPF LSM and IMA active at boot; the suite skips where either is not |
| `lsm-exec-network` | 91 | none | 6.18 | datapath | Only the executables in the set reach the network, at socket_create and socket_connect: observe reports by pid and inode, enforce refuses with a permission error, the agent's own sockets and the listed binary pass. Needs the BPF LSM active at boot (lsm=bpf), which the agent VM's boot line sets |
| `lsm-host-refuse` | 171 | none | 6.18 | datapath | Host rules decided in the kernel at bprm_check_security, socket_connect, socket_bind and path_chroot, and with no fallback at task_fix_setuid, kernel_load_data, ptrace_access_check and sb_mount: 171 writes one rule per hook, reads the act counted and let through in shadow, refused with a permission error in enforce, the agent's own acts never refused, and a connect rule narrowed to TCP or UDP holding for its protocol only. Needs the BPF LSM active at boot (lsm=bpf); where it is not, the raw sys_enter tracepoint reports connect, bind and chroot, the protocol read from the descriptor's socket, and never refuses them, and the suite skips the enforce tests; its last test hides bpf from the agent's module list to run the protocol rules on that tracepoint |
| `lsm-tamper-guard` | 162, ebpfsentinel-enterprise/62 | none | 6.18 | datapath | Refuses the signals, ptrace and writes that would end or alter a protected agent. 162 asserts the refusal from the refused side on a lane claiming tamper-guard (one running a build that arms it, EBPFSENTINEL_AGENT_BIN, with its signed stop as EBPFSENTINEL_AGENT_STOP_HOOK): SIGTERM and SIGKILL from root fail with EPERM and the agent keeps answering, opening its /proc/<pid>/mem fails with EPERM, and the signal is alerted as tamper-signal-refused under tamper_protection; every other lane asserts the community agent reports it unarmed. ebpfsentinel-enterprise/tests/integration/suites/62-enterprise-signed-stop.bats asserts a signed stop ends the agent. Needs the BPF LSM active at boot (lsm=bpf) |
| `lsm-write-refusal` | 83 | none | 6.18 | datapath | A writer's write-opens and truncations under a watched directory refused past a count inside a window, nothing refused once the agent is gone, and in shadow nothing refused or raised while the reading counts it by workload. Needs the BPF LSM active at boot (lsm=bpf); the suite skips where it is not |
| `tc-conntrack` | 18, 24, 47, 67, 77 | 3vm | 6.18 | datapath | Connection tracking; kernel-CT kill via kill_flow_via_xdp_ct/skb_ct asserted in 47; refused by name, with the module and the command loading it, when nf_conntrack is unloaded in 77 |
| `tc-dns` | 19, 45, 67 | 3vm | 6.18 | datapath | Passive DNS capture; DoH/DoT detection via ClientHello SNI + dst_port 853 asserted in 45 |
| `tc-ids` | 12, 25, perf/04, 39, 66, 67, 172 | 2vm | 6.18 | datapath | Intrusion detection (TC); ringbuf overrun behaviour at >1 Mpps in perf/04; slow-attack signatures in 39; what the agent decided to drop against what the kernel confirmed it tore down in 66, driven from both sides of the tc hook so the confirmation is not read as a copy of the drop count; an L7 deny the first segment shows reset before the server reads it in 172, read from the server's own log, with a request split over two segments left to the agent and refused after it |
| `tc-nat-egress` | 21, 50, perf/06, 67, 77 | 2vm | 6.18 | datapath | SNAT (TC egress); NPTv6 (RFC 6296) checksum-neutral prefix swap config + CLI/REST surface asserted in 50 (wire-level swap gated on IPv6 routability); SNAT/masquerade datapath throughput overhead measured in perf/06; with fou unloaded it loads with the FOU call switched off, translation still runs and the FOU rule is named on kernel-features in 77 |
| `tc-nat-ingress` | 21, 50, perf/06, 67 | 2vm | 6.18 | datapath | DNAT (TC ingress); NPTv6 reverse-prefix translation surface asserted via REST + CLI in 50; DNAT datapath throughput overhead measured in perf/06 |
| `tc-qos` | 28, 67, 178, perf/09 | 2vm | 6.18 | datapath | Traffic shaping (TC egress); reports through QOS_METRICS counters only, asserted in 28 to move under a saturated pipe while firewall alerts still arrive; the departure time it writes per cgroup, served by sch_fq, measured in perf/09 against a BPF qdisc serving it and against a BPF qdisc shaping by itself; an egress pipe in shape mode paces a TCP transfer to within 5% of its rate through the fq the agent installs, retransmitting less than the same pipe policing, and the classifier's DSCP is read on the wire, in 178 |
| `tc-scrub` | 23, 40, 46, 67 | 3vm | 6.18 | datapath | Packet normalization; TCP timestamp strip and IPv6 hop-limit floor counted on real traffic in 23; spoofed-source amplification drop in 40; byte-level pcap assertions (TTL floor, MSS clamp, DF clear, IP-ID rand) in 46; the bytes of the timestamp strip, hop-limit floor, ECN strip, TOS normalise and TCP flag scrub are asserted by BPF_PROG_TEST_RUN in crates/adapters/tests/ebpf_prog_test_run.rs |
| `tc-threatintel` | 17, 33, 67 | 2vm | 6.18 | datapath | OSINT feed IOC matching (TC) |
| `tracepoint-drop-reason` | 90 | none | 6.18 | datapath | Counts the packets the kernel frees undelivered, under the skb_drop_reason it gives; 90 sends datagrams to a closed port and reads them back as NO_SOCKET on the interface they arrived on |
| `tracepoint-process` | 67, 70, 151, perf/07 | none | 6.18 | datapath | Exec, fork and exit feeding the process table; 67 reads a program that execed after the hooks attached, 70 decides workload rules on the chain of parents it records, 151 reads the arguments the sleepable LSM program copied at exec and the /proc fallback without the BPF LSM, exec() cost measured in perf/07 |
| `tracepoint-signal` | 82, 93 | none | 6.18 | datapath | Signals the named task at its next syscall: the mass encryption run stopped in 82, the reverse shell stopped in 93 |
| `tracepoint-tcp-health` | 71 | none | 6.18 | datapath | Retransmissions, resets and connections opened, failed and closed, counted per pair of ends at the TCP stack's own tracepoints; 71 provokes resets to a closed port and full connections, and reads both ends back |
| `uprobe-crypto` | 104 | none | 6.18 | datapath | Calls into the encryption entry point of libcrypto, libgcrypt and libsodium, counted per process for the mass encryption engine. Suite 104 rewrites the body of each document twice, once with bytes it made itself and once through EVP_EncryptUpdate, and only the second reaches a verdict, on the crypto rate |
| `uprobe-dlp` | 27, 60, 62, perf/06, 67 | 2vm | 6.18 | datapath | SSL/TLS DLP via uprobes; per-container uprobe attach across cgroups in suite 60; TLS-MITM inspection is enterprise-only; uprobe SSL-inspection goodput cost (loopback libssl) measured in perf/06 |
| `xdp-firewall` | 11, 24, 26, perf/04, 40, 67, 69 | 2vm | 6.18 | datapath | L3/L4 stateful firewall (XDP); XDP-drop CPU savings measured in perf/04; amplification ports denied in 40; a port Docker publishes refused before its DNAT in 69 |
| `xdp-firewall-reject` | 42 | 2vm | 6.18 | nightly | TCP RST / ICMP forging tail-call; perf/04 wire-validates checksums + src/dst swap + whitelist bypass |
| `xdp-loadbalancer` | 20, 44, 67, 139 | 2vm | 6.18 | datapath | L4 LB + Maglev; suite 44 (3-VM) covers L2 DSR end-to-end and Maglev disruption bound; suite 139 (3-VM) covers DNAT round trips, weights and least_conn |
| `xdp-pass` | 42, 46 | 2vm | 6.18 | nightly | Test-only XDP_PASS stub attached to the netns side of the veth pair by lib/ebpf_helpers.bash (create_test_netns) so XDP_TX reflections from xdp-firewall-reject reach the namespace; a physical NIC needs no such helper |
| `xdp-ratelimit` | 14, 15, perf/04, 67 | 2vm | 6.18 | pr | Token bucket + sliding window + leaky bucket; SYN cookie at >1 Mpps in perf/04 |
| `xdp-ratelimit-syncookie` | 43 | 2vm | 6.18 | nightly | SYN cookie forging tail-call; suite 43 asserts TcpExtSyncookiesSent + agent metric grow, legit ncat completes, spoofed flood leaves TcpExtSyncookiesRecv flat |
| `xdp-vip-announcer` | 37, 44, 67 | 2vm | 6.18 | nightly | L2 VIP announcer / ARP responder; suite 44 (3-VM) drives the responder + gratuitous-ARP + is_self_announced predicate from a real client |

#### CLI subcommands (48)

| Feature | Suites | Topology | Kernel | Profile | Notes |
|---|---|---|---|---|---|
| `alerts` | 04, 25, 34 | 2vm | 6.18 | pr | Alert list + e2e + SSE stream |
| `aliases` | 16 | 2vm | 6.18 | pr | Alias status and resolved content read back through /api/v1/aliases in 16, including an alias that does not exist |
| `attestation` | 170 | none | 6.18 | nightly | quote, enrolment and activate-credential against the TPM the warden holds |
| `audit` | 04 | none | n/a | pr | Audit log + rule history |
| `capture` | 49 | 2vm | 6.18 | datapath | Manual packet capture (start/list/stop) with tcpdump-parseable pcap export asserted in 49 |
| `config` | 16, 17, 23, 25, 35, 52, 148 | 2vm | 6.18 | pr | Effective configuration and reload through /api/v1/config; reload asserted under sustained load in 52 and against the operator-managed flag in 35; a section checked without being written, its refusal placed at a line and column, and its JSON Schema served, in 16, and through `config check` and `config schema` in 148 |
| `conntrack` | 18, 16 | 2vm | 6.18 | pr | Connection tracking inspection + flush |
| `ddos` | 15, 22, 38, 39, 40 | 2vm | 6.18 | pr | DDoS protection + scrub; MHDDoS flood matrix in 38; slow-attack T1499.002 in 39; amplification T1498.002 in 40 |
| `dlp` | 16, 27 | 2vm | 6.18 | pr | DLP status and pattern list; the uprobe datapath behind them is asserted in 27 |
| `dns` | 04, 19 | 2vm | 6.18 | pr | DNS cache, stats, blocklist |
| `domains` | 04 | none | n/a | pr | Domain reputation + blocklist |
| `ebpf` | 16, 60, 62, 77, 79 | 2vm | 6.18 | pr | Program load status through /api/v1/ebpf/status; the per-container uprobe inventory in 60; the kernel floor refusal and the kernel-features verdicts in 77; the hidden port and hidden process sweeps in 79 |
| `exposure` | 90, 148 | none | 6.18 | datapath | exposure listeners; 90 reads the listing through the API, 148 drives the CLI leaf |
| `fingerprints` | 29, 41 | 2vm | 6.18 | nightly | JA4 cache + client-diversity (curl/openssl/python/go/MHDDoS) on suite 41 |
| `firewall` | 03, 11, 26, 40 | 2vm | 6.18 | pr | L3/L4 rule CRUD + eBPF scenarios; amplification UDP-port denies in 40 |
| `flows` | 04, 18 | 2vm | 6.18 | pr | Aggregated connection map |
| `geoip` | 30 | 2vm | 6.18 | datapath | GeoIP status and address lookup against the fixture database in 30 |
| `health` | 02 | none | n/a | pr | /healthz + /readyz |
| `hostrules` | 78, 135 | none | 6.18 | datapath | Host rules through /api/v1/host-rules and /api/v1/host-rules/intents: a written rule loads in shadow beside the shipped ones, its shadow count rises per workload with no alert, promotion to enforce kills the process and alerts, and an intention the host does not feed carries the same reason everywhere it is named |
| `identity` | 35 | none | n/a | pr | Operator-managed flag, hostname, version |
| `ids` | 12, 16, 33, 55, 59 | 2vm | 6.18 | pr | IDS status and rule list; the rules are asserted over IPv6 in 55 and under a real SSH brute force in 59 |
| `investigate` | 04 | none | n/a | pr | IP correlation across alerts/CT/DNS/blacklist |
| `ips` | 13, 16, 38, 39, 136 | 2vm | 6.18 | pr | Intrusion prevention + auto-blacklist; MHDDoS flood matrix in 38; slowhttptest in 39; a block rule with kill_process stops the local process behind the flow and one without it leaves it running in 136 |
| `l7` | 16, 29, 38, 39 | 2vm | 6.18 | pr | L7 firewall rules (HTTP/SMTP/FTP/SMB inspection); MHDDoS flood matrix in 38; slow-request timeout in 39 |
| `lb` | 16, 20, 37 | 2vm | 6.18 | pr | Load balancer services + VIPs |
| `learning` | 87 | none | 6.18 | datapath | Learning window list and status, read back in 87 after the window came back from a restart |
| `metrics` | 02 | none | n/a | pr | Prometheus metrics |
| `mitre` | 16, 51, 87 | 2vm | 6.18 | pr | MITRE coverage matrix; suite 87 asserts a disabled IDS is listed under switched_off and not as coverage; suite 16 asserts GET /api/v1/mitre/coverage (technique/tactic consistency), suite 51 enforces that every alert-producing suite carries a MITRE assertion |
| `nat` | 16, 21, 50 | 2vm | 6.18 | pr | NAT + NPTv6; NPTv6 prefix translation covered by suite 50 |
| `netpol` | 87 | none | 6.18 | datapath | NetworkPolicy compiled for the pods of one node. 87 has the replay route and the netpol replay command refuse, with the reason, on a node that reads no network policy. The refusal of a flow a policy denies is asserted by 159 on a node the chart alone installs; the replay against a cluster's pods needs a node reading a cluster, and the operator's coexistence suite 04-networkpolicy-enforce.bats asserts it on kind |
| `processes` | 93 | none | 6.18 | datapath | What a pid is, from its exec to its exit. The REST route it reads is asserted in 67; show and list are driven in 93 on the shell a detection named |
| `qos` | 16, 28 | 2vm | 6.18 | pr | QoS / traffic shaping |
| `ratelimit` | 04, 14, 16, 38 | 2vm | 6.18 | pr | Rate limit policies; MHDDoS flood matrix in 38 |
| `responses` | 48 | 2vm | 6.18 | datapath | Manual time-bounded response actions (create/list/revoke + TTL auto-expire) asserted via REST + CLI parity in 48 |
| `routing` | 16, 32, 53 | 2vm | 6.18 | pr | Gateway and route list through /api/v1/routing; failover ordering in 53 |
| `score` | 04 | none | n/a | pr | 0-10 network risk score |
| `status` | 01, 02 | none | n/a | pr | Runtime status query |
| `stop` | ebpfsentinel-enterprise/62 | none | n/a | manual | Posts a signed stop document to the agent and keeps it stopped. Only a tamper-protected agent demands the signature, so the suite lives in the enterprise repository: 62 runs the agent under a unit, stops it with the console's document and reads the stop status off the journal |
| `surface` | 80 | none | 6.18 | datapath | What is installed, root by root, through /api/v1/surface/packages, with the distribution each root's os-release names, the same root exported as CycloneDX and SPDX through /api/v1/surface/packages/{pid}/sbom and the surface sbom command (each package URL carrying the distribution), and the modules a running Go program (containerd or dockerd) states from its own build information, and every file live processes map executable through /api/v1/surface/loaded, joined to the package owning it in that process's root (a program started in the suite appears with its libc owned by libc6 and leaves when stopped, a chrooted process is attributed to its own root), and every listener through /api/v1/surface/listening with the packages its process maps, the connections it took and who the policy lets reach it (a Python server started in the suite names libc6 and its interpreter's package and leaves when stopped), and the whole of it summed through /api/v1/surface and the bare surface command (every installed package mapped or not, every listener under one origin, a server reachable from anywhere listed with its packages): the CLI's tables and JSON agree with the routes |
| `threatintel` | 16, 17, 33 | 2vm | 6.18 | pr | OSINT feed CRUD + IOC matching + STIX feed |
| `tls` | 58 | none | n/a | datapath | TLS status through /api/v1/tls/status, read while the PQ-hybrid handshake sweep runs in 58 |
| `top` | 04 | none | n/a | pr | Top talkers by traffic volume |
| `trace` | 87 | none | 6.18 | datapath | trace through the loaded programs, naming the deny rule a crafted packet meets, in 87 |
| `uninstall` | 140 | none | 6.18 | datapath | Removes the pins and the state a graceful stop leaves behind, so nothing of the agent keeps enforcing; asserted in 140 after enforcement survived the agent |
| `version` | 01 | none | n/a | pr | Version + build info |
| `wardenpolicy` | 57 | none | 6.18 | datapath | Writes the warden's policy from the agent's configuration before the warden starts; every rootless start in the suites runs it, 57 through the token loader's start |
| `watch` | 34 | none | n/a | pr | SSE alerts stream (tail -f) |
| `zones` | 31 | 2vm | 6.18 | datapath | Zone, policy and status reads through /api/v1/zones in 31 |

#### Domain modules (46)

| Feature | Suites | Topology | Kernel | Profile | Notes |
|---|---|---|---|---|---|
| `alert` | 04, 25, 34, 61 | 2vm | 6.18 | pr | Alert pipeline + routing; outbound delivery asserted in 61 across all three senders - webhook (POST + JSON body identity + route headers + 5xx retry + SSRF refusal of a loopback target), email (SMTP envelope + body) and OTLP (export on /v1/logs with the alert attributes) |
| `alias` | 16 | none | n/a | pr | AliasSet (CIDR aliases); suite 16 covers alias_count plus PUT /api/v1/aliases/{id}/content on an External alias (accept, with the kernel set entries it answers) and on ip_set / unknown / invalid-CIDR inputs (reject) |
| `audit` | 04 | none | n/a | pr | Audit trail + rule history |
| `auth` | 07, 36, 169 | none | n/a | pr | JWT/OIDC/JWKS/API-key + RBAC; a key set publishing ML-DSA-65 holds every token to its cosignature |
| `capture` | 49, 62 | 2vm | 6.18 | datapath | Pcap export lifecycle (Running → Completed) + on-disk pcap validity asserted in 49; broker-provided AF_PACKET sockets (PcapOpen fd hand-off) asserted in 62 |
| `clusterip` | ebpfsentinel-operator/coexistence/03 | none | 6.18 | manual | The plan deciding which Services an opted-in workload resolves at connect and which stay with kube-proxy. Exercised by the operator's coexistence suite 03-clusterip.bats on kind, where an opted-in pod's connection is translated and a bystander's stays with kube-proxy; the plan is built from the cluster's Services and EndpointSlices, which no lane here serves |
| `conntrack` | 16, 18, 24, 47, 62, 66 | 3vm | 6.18 | pr | Connection tracking; kernel-CT kill on block-rule injection mid-flow in 47; what the kernel confirmed it tore down against what the agent decided, on both sides of the tc hook order, in 66; GET /api/v1/conntrack/events SSE stream, a tracked flow read back from the listing and removed by the flush asserted in 18 on the datapath lane; brokered teardown from the user-namespace agent asserted in 62 |
| `container` | 54, 130, 131, 137, 166 | 2vm | 6.18 | nightly | cgroup_id enrichment via Docker enricher + resolver metric surface asserted in 54; a Podman container named by id, name and image, rootful and rootless through its user's own socket, with each runtime reported reachable, in 130; a container containerd and CRI-O start through the CRI attributed to its id, its runtime and its scope in 131, both on the vagrant-runtimes lane; a veth created after start-up, its peer in a namespace of its own, carries the agent's TC programs within seconds and the window before the attach is counted under its kind, in 137; the agent and the warden themselves run by rootful Podman from the published compose file, unprivileged, enforcing a deny rule, and gone on compose down, in 166. Per-tenant cgroup filtering is enterprise-only and is tested in the enterprise repo |
| `coverage` | 87, ebpfsentinel-operator/coexistence/08 | k8s | 6.18 | datapath | What the node agent sees of each pod and why it misses what it misses. 87 asserts the refusal on a node without a pod inventory; the operator's coexistence suite 08-pods-and-guests.bats reads the per-pod report on kind beside Cilium and Calico (the test pod listed with its attached link and an unobserved loopback) and the counts and named gaps the operator folds into the agent resource's status |
| `ddos` | 15, 22, 38, 39, 40 | 2vm | 6.18 | pr | DDoS detection + policy; MHDDoS flood matrix in 38; service-exhaustion in 39; amplification in 40 |
| `dlp` | 16, 27, 60, 62, 150, perf/06 | 2vm | 6.18 | pr | Data loss prevention; suite 27 covers pattern match + uprobe attach, suite 60 the per-container attach path, suite 62 the brokered DlpScan + AttachUprobe half, suite 150 a secret past the first 4,096 bytes of one write and the dlp.record_bytes bounds. TLS-MITM proxy is enterprise-only; wire-level malicious-MITM + decrypted-payload assertions remain 3-VM deferrals (need mitmproxy + injected-CA topology). uprobe SSL-inspection goodput cost benched in perf/06 |
| `dns` | 04, 19, 45, 55 | 3vm | 6.18 | pr | DNS intel; DoH/DoT detection via ClientHello SNI + dst_port 853 in 45; AAAA query parser-readiness asserted in 55 |
| `drops` | 90 | none | 6.18 | datapath | Kernel drop reasons as readable counts, fed by tracepoint-drop-reason; 90 reads NO_SOCKET back with its description |
| `egress` | 173 | none | n/a | datapath | The policy every agent-initiated request is held to: a feed on a private address refused at load naming egress.allow_private, then loaded once its network is listed; an entry over the link-local range refused; a feed under a name only egress.proxy resolves loaded through the proxy, its request read from the proxy's log |
| `exposure` | 90 | none | 6.18 | datapath | What this node exposes, read off the socket hooks, and who bound it; 90 binds two listeners after start and reads one reachable by the default policy and one closed by a deny rule |
| `file_watch` | 94, 97 | none | 6.18 | datapath | Changes to watched files and the process that made them on the host, and a change to the agent's own configuration, asserted in 94. A file a container writes, matched by a host rule at the path the container sees and never at the path under Docker storage, asserted in 97 |
| `firewall` | 03, 11, 24, 26, 40, 47, 55 | 3vm | 6.18 | pr | Stateful L3/L4 firewall; amplification UDP-port denies in 40; mid-flow block + CT-kill in 47; IPv6 CIDR rule round-trip + v4↔v6 co-existence asserted in 55 |
| `flow` | 90, 141 | none | 6.18 | datapath | Flow records and their encodings; 90 exports a connection to the JSON lines sink and reads it back with the export status; 141 decodes the IPFIX data record with its template, the RFC 5424 syslog and CEF messages, the OTLP log record over HTTP and the JSON lines of one tracked connection at the collector |
| `guest` | 73, 74, 75 | none | 6.18 | nightly | The virtual machines whose traffic crosses this host: a tap device in 73, a policy decided on a guest in 74, a libvirt domain in 75 |
| `hidden` | 79 | none | 6.18 | datapath | Hidden ports and hidden processes on a busy host: listeners in two network namespaces, SO_REUSEPORT, TIME_WAIT, a many-threaded process and process churn, and neither sweep reports anything twice in a row; the process sweep stays inside its time and CPU budget. The positive case is unit-tested at the port boundary, since a real one needs a rootkit |
| `hostrule` | 78, 135 | none | 6.18 | datapath | Intent catalogue, typed matchers, shadow book and promotion, decided on process start and exit fed by tracepoint-process; the rule and event grammar is also fuzzed by fuzz_host_rule |
| `identity` | 107 | 2vm | 6.18 | nightly | This node's addresses as names another node can read, and the peer's names on a flow. 107 opens a TCP connection and sends UDP datagrams from a named program on the agent's machine to the attacker VM, reads both back off /api/v1/conntrack/connections with that program's pid and executable while the far end records the agent's address, and asserts no flow carries a peer, since no list of remote identities was handed to this agent. The two-end reading, a peer named from the list another agent publishes, needs the routes that publish and take that list, which are the enterprise agent's, so it is asserted beside them |
| `ids` | 12, 25, 38, 39, 55, 59, 66, 130, 155 | 2vm | 6.18 | datapath | Intrusion detection engine; a rule scoped to one container by name fires on that container behind its own bridge link and not on a neighbour sending the same, in 130 on the vagrant-runtimes lane; the block branch's two counters - the attempt and the kernel's own confirmation of the conntrack tear-down - asserted against each other in 66; behavioural signatures stressed in 38; slow-attack signatures in 39; IPv6-scoped signature surface asserted in 55 (and a wire-level IPv6 probe firing the tc-ids alert on the local lane); SSH brute-force threshold rule surface + MITRE T1110(.001) alert path asserted in 59 (and a real hydra credential burst firing the same alert); imported Suricata dataset, datarep and iprep keywords raise their rules on matching DNS names and addresses, and an iprep naming an undeclared category is refused at import, in 155 |
| `inventory` | 80 | none | 6.18 | datapath | The host's dpkg database agrees with dpkg-query, a chroot's Alpine database is read under kind other with the distribution its os-release names, and a link climbing out of a root finds nothing. rpm's sqlite reader and every parser are unit-tested against databases taken from real images |
| `ips` | 13, 16, 38, 39, 55, 59, perf/03 | 2vm | 6.18 | pr | Auto-blacklist + whitelist; MHDDoS flood matrix in 38; slowhttptest in 39; IPv6 blacklist-write surface asserted in 55; SSH brute-force auto-block under threshold count + auto-blacklist capture asserted in 59; in-kernel blacklist-injection control-plane latency (100/1K) benched in perf/03 |
| `l2` | 37, 44, 62 | 2vm | 6.18 | nightly | L2 binding + self-whitelist; DSR end-to-end covered by suite 44; gratuitous ARP brokered through the warden (ArpAnnounce) asserted in 62 |
| `l7` | 16, 29, 38, 39, 56, 172 | 2vm | 6.18 | pr | HTTP/TLS/SNI/gRPC/SMTP/FTP/SMB; which rules are enforced before the server, on the API and in l7 list, in 172; slow-request timeout in 39; SMTP/FTP/SMB matcher round-trip + parser robustness (truncated TCP, invalid-protocol POST rejection) asserted in 56. real swaks, lftp and smbclient dialogues on the wire asserted in 56 (SMTP EHLO on the audit trail, FTP PORT and SMB1 negotiate denied) |
| `learning` | 87 | none | 6.18 | datapath | Watching a node for a window and holding what it reached; 87 opens windows, restarts the agent and reads one back running with the downtime as a gap and one interrupted past its deadline, then its edges, policy, segmentation and stop |
| `loadbalancer` | 16, 20, 37, 44, 166 | 2vm | 6.18 | pr | Maglev + DSR; 3-VM end-to-end coverage via suite 44; ICMP backend checks sent by the warden for a rootless agent in 166 |
| `nat` | 16, 21, 50, perf/03, perf/06 | 2vm | 6.18 | pr | SNAT/DNAT/NPTv6; NPTv6 rule CRUD + tc-nat-egress config surface asserted in 50; NPTv6 control-plane add latency in perf/03; SNAT/DNAT datapath throughput overhead in perf/06 |
| `netpol` | 159, ebpfsentinel-operator/coexistence/04 | k8s | 6.18 | nightly | Kubernetes NetworkPolicy compiled for the pods of one node. 159 installs the OSS chart alone on a minikube node whose bridge CNI enforces no policy, with no operator and no custom resource: in enforce a policy admitting nothing into a pod refuses a connect and ingress_refused rises, lifted the path reopens, and in observe the same policy lets the connect through while ingress_would_refuse rises and ingress_refused stays. The operator's coexistence suite 04-networkpolicy-enforce.bats applies it beside Calico and Cilium on kind |
| `network_program` | 88 | none | 6.18 | datapath | Programs other than the agent's on the node's network path; 88 attaches an XDP program from outside the agent and reads it back as foreign, detaches the agent's own link without the guard and reads the alert, and puts another program in its place and reads that it replaced the agent's |
| `process` | 67, 70, 93 | none | 6.18 | datapath | The process table: a pid from exec to exit with its chain of ancestors; read through REST in 67, the chain decides workload rules in 70, the reverse shell, fileless and server-descendant detections and their process kill in 93 |
| `qos` | 16, 28, 178 | 2vm | 6.18 | pr | Traffic shaping policies; shape mode against police mode on one pipe, fq installed by the agent and a classifier's DSCP mark, in 178 |
| `ransom` | 81, 82, 83, 84, 96, 101, 104, 108 | none | 6.18 | nightly | Mass encryption recognised by signals that agree: the shadow verdict in 81, the stop in 82, the write refusal with the BPF LSM in 83 and through fanotify in 84, and in 96 a partial encryption raised on the header while the sampled entropy stays flat, and one past the sampled window that nothing reads; a share encrypted by a client on another address in 101 and from a second machine in 108, the writer named by its address through smbd rather than smbd named as the run; and in 104 the encryption call counter, including a self-made rewrite reaching the verdict on a snapshot destroyed just before it |
| `ratelimit` | 04, 14, 38 | 2vm | 6.18 | pr | Token bucket + variants; exhaustion under flood in 38 |
| `raw_socket` | 88 | none | 6.18 | datapath | Packet sockets open on the node and the classic BPF filter behind them; 88 opens an AF_PACKET socket, with and without a classic filter, and reads its holder, its filter length and the alert |
| `response` | 48 | 2vm | 6.18 | datapath | In-memory ResponseEngine create/list/revoke + TTL auto-expire asserted in 48; auto_response → IpsService → firewall-map mirroring exercised separately by the auto-response pipeline (not in 48) |
| `routing` | 32, 53, 165, 179 | 3vm | 6.18 | datapath | Multi-WAN routing; failover ordering + REST + metrics surface asserted in 53 (priority-ordered list, gateways_total gauge, failovers_total counter, SIGHUP-driven priority swap). The in-process probe loop marking gateways down, the WAN_ALL_DOWN alert and an API-added gateway being probed are asserted in 53. On the 3-VM lane, 165 takes the primary uplink down under a running ping: the primary is reported down, the failover counter moves, the default route and the ping's packets move to the backup link, and both come back when the link does. 179 splits traffic by policy between two real uplinks: by source and by zone, the policies API and the kernel's rules read back, the main table's specific routes kept first, and the policies withdrawn while their gateway fails its health check |
| `share_writes` | 85 | none | 6.18 | datapath | A host writing to file shares it never wrote to, read off its own flows, including the sealed SMB 3 case |
| `tcp_health` | 71 | none | 6.18 | datapath | TCP health per edge as named counters, fed by tracepoint-tcp-health; 71 reads the no_listener resets and both ends of a connection |
| `telemetry` | 106 | none | n/a | datapath | Anonymous heartbeat of version and eBPF load state. The destination is a build-time constant, so the lane's build carries a loopback one and suite 106 receives the beat on a sink beside the agent: three fields and nothing else, the identifier kept across a restart, silence under EBPFSENTINEL_TELEMETRY_DISABLE |
| `threatintel` | 16, 17, 33, 173 | 2vm | 6.18 | pr | OSINT feeds + IOC + STIX |
| `trace` | 87 | none | 6.18 | datapath | One crafted packet run through the loaded programs, each stage's verdict; 87 traces a five-tuple a deny rule names and reads the stage that stopped it, and one it does not name |
| `workload` | 67, 70, 92, 95, 149 | none | 6.18 | datapath | The workload block naming the process, cgroup and container behind a flow; 70 asserts rules decided on its ancestry, 92 on its executable, unit and cgroup, 95 the processes allowed to resolve and the resolvers every process may use, 149 the label a cgroup directory carries |
| `zone` | 31 | 2vm | 6.18 | datapath | Zone-based policy |

#### Capabilities above the floor (25)

| Feature | Suites | Topology | Kernel | Profile | Notes |
|---|---|---|---|---|---|
| `attribution` | 70 | none | 6.18 | datapath | The workload named on a flow |
| `bpf_lsm` | 83, 86 | none | 6.18 | datapath | A write refused at an LSM hook in 83; the boot parameter named when bpf is missing from the module list in 86 |
| `bpf_prog_signing` | 86, 156, 157, 158 | none | 6.18 | datapath | 86 reads bpf_prog_signing on the kernel-features route and the signing block of the crypto posture; 156 loads every program through a loader signed at build, against the keyring the warden made, reads the serial and certificate digest on the posture, and sees a loader signed by a key the keyring does not hold refused and the program loaded unsigned, with the warden's guard kept off so the posture says verified but not enforced. 157 attaches the guard and reads enforced, an unsigned token load refused and a signed one loaded. Both skip where the kernel does not verify signatures, 157's guarded half also where the BPF LSM is not active. 158 holds the same enforced posture under lockdown=confidentiality, beside the list of programs the kernel loads and refuses there (lockdown-programs.toml), and skips off the lockdown lane |
| `cgroup_labels` | 149 | none | 6.18 | datapath | A cgroup carrying the label a rule names refused, another label and none let through; the route and the start-up log name the path reading the label; where the kernel reads it, a label set on the client's own cgroup refuses its next connect, skipped where the agent reads it |
| `copy_from_user_str` | 86, 151 | none | 6.18 | datapath | 86 reads the report; 151 shows a process with the arguments it was started with although it rewrote them at once, which only the copy made at exec can see, and the /proc fallback without the BPF LSM |
| `dlp_whole_record` | 150 | none | 6.18 | datapath | A secret 12,000 bytes into one SSL_write raises an alert where the probes read the whole record; skipped where the kernel leaves them on the bounded copy, which the route and the start-up log both name |
| `executable_digest` | 154 | none | 6.18 | datapath | 154 reads the capability active where the BPF LSM and IMA run, then the process table's digest of a started binary against sha256sum, a second exec answered from the kept entry and an append dropping it; skipped where either LSM is missing at boot |
| `file_kfuncs` | 77 | none | 6.18 | datapath | Probed and reported in 77 |
| `host_refuse` | 171 | none | 6.18 | datapath | A host rule refused at bprm_check_security, socket_connect, socket_bind and path_chroot with EPERM in 171, counted and let through in shadow, the agent's own connect never refused; the enforce half skips where the BPF LSM is not active |
| `host_refuse_host_hooks` | 171 | none | 6.18 | datapath | A setuid back to root, a module handed over in memory, an open of another process's memory and a tmpfs mount counted and let through in shadow and refused with EPERM in enforce in 171; without the BPF LSM the four intents are not applicable and say why |
| `ima_executables` | 170 | none | 6.18 | nightly | the capability's state against the warden's executable in the IMA list a quote pages out, and the capability active under the policy measuring executables the agent VM loads at boot, in 170 |
| `immediate_signal` | 82 | none | 6.18 | datapath | A run spinning without a syscall after its writes killed at once; skipped where the kernel signals at the next syscall only |
| `network_executables` | 91, 132 | none | 6.18 | datapath | Needs the BPF LSM active at boot, which the agent VM's boot line sets; 132 has an enforcing list refuse to start where bpf is masked out of the module list, naming the lsm= parameter, an observing one start, and an enforcing one refuse to start with no BPF token rather than serve an API enforcing nothing |
| `process_signal` | 82 | none | 6.18 | datapath | A run encrypting files stopped by the signal |
| `process_tracing` | 70 | none | 6.18 | datapath | The process and its lineage behind a flow |
| `qos_departure_time` | 178 | 2vm | 6.18 | nightly | 178 reads the capability active once the agent put fq at the root of the interface, then a paced transfer within 5% of the pipe's rate |
| `quarantine` | ebpfsentinel-enterprise/26 | none | 6.18 | manual | Nothing in this agent arms a quarantine, which only the enterprise automated response calls, so the suite lives beside that response: ebpfsentinel-enterprise/tests/integration/suites/26-enterprise-quarantine.bats reads the workload's connections refused for the window, a stream it held before the alert cut and counted as dropped, a child cgroup it creates held as well, reaching the network again once it closes, and the release audited |
| `routing_policies` | 179 | 3vm | 6.18 | nightly | 179 reads the capability active once the rules are written, then the rules in the kernel and the traffic they move between two uplinks |
| `self_protection` | 88 | none | 6.18 | datapath | 88 reads the guard as protected and has a detach of the agent's XDP link refused where the BPF LSM runs, and reads it unprotected with the detach succeeding where bpf is masked out of the module list |
| `tamper_protection` | ebpfsentinel-enterprise/62 | none | 6.18 | manual | A signal, a trace or an unpin aimed at the agent refused unless a signed stop opened the window. Armed only by the enterprise layer: 62 asserts the refusal and the signed stop. Needs the BPF LSM active at boot (lsm=bpf) |
| `tcp_send_timestamps` | 152 | none | 6.18 | datapath | 152 reads the capability active, writes over connections to a listener in the test namespace and reads the time to scheduled, sent and acked back per edge, leaves forty connections untimed under a sample of one in 65536, then turns send_latency off and reads the round trip still sampled with no write timed |
| `tpm_quote` | 170 | none | 6.18 | nightly | program loads measured into the TPM PCR by the warden, read back through a quote on a software TPM lane |
| `workload_firewall` | 70, 72, 92, 98, 99 | none | 6.18 | nightly | Rules on a workload's ancestry in 70, inside LXC containers in 72, and written as Docker container labels in 98: an enforced deny, an allow list with a default deny, observe raising without refusing, a malformed label refused and reported, and a container started after the agent policed without a reload. Hooks the kernel refused to attach stop an agent whose rule or labels would refuse, are reported off with the reason under a rule that observes, and turn a reload to enforce away in 99 |
| `write_refusal` | 83, 84, 100 | none | 6.18 | datapath | At the LSM hook in 83 and through the fanotify permission group in 84; in 100 the ordinary workloads writing under a counted directory at the shipped threshold, and a package upgrade by the expected writer under a held one, refuse nothing |
| `xdp_pull_data` | 86, 153 | none | 6.18 | datapath | 153 reads it active, attaches the firewall in driver mode on a 9000-byte veth and has a jumbo datagram dropped on a refused port and delivered whole elsewhere; a veth keeps the headers in the first buffer, so the pull itself is not made to fire |

#### API operations (161)

| Operation | Suites |
|---|---|
| `DELETE /api/v1/captures/{id}` | 49 |
| `DELETE /api/v1/config/overlay` | 177 |
| `DELETE /api/v1/ddos/policies/{id}` | 15 |
| `DELETE /api/v1/dns/cache` | 04, 19 |
| `DELETE /api/v1/domains/blocklist/{domain}` | 04 |
| `DELETE /api/v1/firewall/l7-rules/{id}` | 04, 29 |
| `DELETE /api/v1/firewall/rules/{id}` | 03 |
| `DELETE /api/v1/ips/blacklist/{ip}` | 55 |
| `DELETE /api/v1/lb/services/{id}` | 16, 20 |
| `DELETE /api/v1/nat/nptv6/{id}` | 21, 50 |
| `DELETE /api/v1/qos/classifiers/{id}` | 28 |
| `DELETE /api/v1/qos/pipes/{id}` | 28 |
| `DELETE /api/v1/qos/queues/{id}` | 28 |
| `DELETE /api/v1/ratelimit/rules/{id}` | 04, 14 |
| `DELETE /api/v1/responses/{id}` | 48 |
| `DELETE /api/v1/routing/gateways/{id}` | 32 |
| `DELETE /api/v1/zones/policies/{id}` | 31 |
| `DELETE /api/v1/zones/{id}` | 31 |
| `GET /api/v1/agent/identity` | 169, 35, 36 |
| `GET /api/v1/agent/status` | 02, 08, 105, 130, 141, 30 |
| `GET /api/v1/alerts` | 04, 100, 101, 102, 108, 12, 13, 130, 131, 135, 136, 138, 14, 142, 143, 150, 155, 162, 168, 17, 171, 172, 19, 25, 27, 28, 29, 30, 38, 39, 40, 41, 43, 44, 45, 51, 52, 53, 54, 55, 56, 59, 60, 61, 71, 74, 75, 78, 79, 81, 82, 83, 84, 85, 88, 90, 91, 92, 93, 94, 95, 96, 97, 98 |
| `GET /api/v1/alerts/stream` | 34 |
| `GET /api/v1/alerts/{id}` | 34 |
| `GET /api/v1/aliases/status` | 16 |
| `GET /api/v1/attestation/enrolment` | 170 |
| `GET /api/v1/attestation/quote` | 170 |
| `GET /api/v1/audit/logs` | 04, 164, 167, 48, 56 |
| `GET /api/v1/audit/rules/{id}/history` | 04, 164 |
| `GET /api/v1/captures` | 142, 49 |
| `GET /api/v1/config` | 16, 23, 25 |
| `GET /api/v1/config/overlay` | 177 |
| `GET /api/v1/config/{section}/schema` | 16 |
| `GET /api/v1/conntrack/connections` | 107, 161, 18 |
| `GET /api/v1/conntrack/events` | 18 |
| `GET /api/v1/conntrack/status` | 16, 18, 21, 65 |
| `GET /api/v1/crypto/posture` | 169, 58, 86 |
| `GET /api/v1/ddos/attacks` | 15, 22 |
| `GET /api/v1/ddos/attacks/history` | 15, 22 |
| `GET /api/v1/ddos/policies` | 15, 22, 30 |
| `GET /api/v1/ddos/status` | 15, 22, 30 |
| `GET /api/v1/dlp/patterns` | 16, 27 |
| `GET /api/v1/dlp/scope` | 87 |
| `GET /api/v1/dlp/status` | 16, 27 |
| `GET /api/v1/dns/blocklist` | 04, 19, 33 |
| `GET /api/v1/dns/cache` | 04, 19, 55 |
| `GET /api/v1/dns/stats` | 04, 19 |
| `GET /api/v1/dns/status` | 33 |
| `GET /api/v1/domains/reputation` | 04, 19 |
| `GET /api/v1/ebpf/coverage` | 87 |
| `GET /api/v1/ebpf/drop-reasons` | 90 |
| `GET /api/v1/ebpf/foreign-programs` | 88 |
| `GET /api/v1/ebpf/guests` | 73, 74, 75 |
| `GET /api/v1/ebpf/hidden-ports` | 79 |
| `GET /api/v1/ebpf/hidden-processes` | 79 |
| `GET /api/v1/ebpf/kernel-features` | 100, 149, 150, 152, 153, 154, 170, 178, 179, 27, 62, 77, 82, 83, 84, 86, 88, 95, 99 |
| `GET /api/v1/ebpf/raw-sockets` | 88 |
| `GET /api/v1/ebpf/status` | 06, 16, 162, 62, 68, 77 |
| `GET /api/v1/ebpf/uprobes` | 27, 60 |
| `GET /api/v1/exposure/listeners` | 90 |
| `GET /api/v1/fingerprints/summary` | 41 |
| `GET /api/v1/firewall/l7-rules` | 04, 172, 29, 30, 56 |
| `GET /api/v1/firewall/rules` | 03, 07, 105, 11, 143, 26, 30, 55, 76 |
| `GET /api/v1/firewall/shadow` | 76 |
| `GET /api/v1/firewall/workload/fqdn` | 92 |
| `GET /api/v1/firewall/workload/labels` | 92, 98 |
| `GET /api/v1/firewall/workload/reach` | 70 |
| `GET /api/v1/firewall/workload/rules` | 70, 72, 92, 95, 98 |
| `GET /api/v1/flows/export` | 141, 90 |
| `GET /api/v1/geoip/lookup` | 30 |
| `GET /api/v1/geoip/status` | 30 |
| `GET /api/v1/host-rules` | 135, 171, 78 |
| `GET /api/v1/host-rules/intents` | 171, 78 |
| `GET /api/v1/host-rules/mass-encryption` | 100, 104, 81 |
| `GET /api/v1/host-rules/refusals` | 171 |
| `GET /api/v1/host-rules/write-refusal` | 83, 84 |
| `GET /api/v1/ids/rules` | 102, 12, 16, 55, 59 |
| `GET /api/v1/ids/status` | 12, 16, 33 |
| `GET /api/v1/ids/suricata/report` | 102, 155 |
| `GET /api/v1/ips/blacklist` | 04, 13, 39, 55, 59 |
| `GET /api/v1/ips/domain-blocks` | 13, 16 |
| `GET /api/v1/ips/rules` | 04, 13, 136, 59 |
| `GET /api/v1/lb/services` | 16, 20 |
| `GET /api/v1/lb/services/{id}` | 16, 20 |
| `GET /api/v1/lb/status` | 16, 20 |
| `GET /api/v1/lb/vips` | 37 |
| `GET /api/v1/lb/vips/bgp` | 37 |
| `GET /api/v1/learning/sessions` | 87 |
| `GET /api/v1/learning/sessions/{id}` | 138, 87 |
| `GET /api/v1/learning/sessions/{id}/edges` | 87 |
| `GET /api/v1/learning/sessions/{id}/policy` | 87 |
| `GET /api/v1/learning/sessions/{id}/segmentation` | 138, 87 |
| `GET /api/v1/mitre/coverage` | 16, 87 |
| `GET /api/v1/nat/nptv6` | 21, 50 |
| `GET /api/v1/nat/rules` | 16, 21 |
| `GET /api/v1/nat/status` | 16, 21 |
| `GET /api/v1/processes` | 151, 67 |
| `GET /api/v1/processes/{pid}` | 154, 72 |
| `GET /api/v1/qos/classifiers` | 28 |
| `GET /api/v1/qos/pipes` | 28 |
| `GET /api/v1/qos/queues` | 28 |
| `GET /api/v1/qos/shaping` | 103 |
| `GET /api/v1/qos/status` | 28 |
| `GET /api/v1/ratelimit/rules` | 04, 14, 177, 48, 55 |
| `GET /api/v1/responses` | 48 |
| `GET /api/v1/routing/gateways` | 16, 165, 32, 53 |
| `GET /api/v1/routing/policies` | 179 |
| `GET /api/v1/routing/routes` | 32 |
| `GET /api/v1/routing/status` | 16, 32, 53 |
| `GET /api/v1/services/graph` | 90 |
| `GET /api/v1/surface` | 80 |
| `GET /api/v1/surface/listening` | 80 |
| `GET /api/v1/surface/loaded` | 80 |
| `GET /api/v1/surface/packages` | 80 |
| `GET /api/v1/surface/packages/{pid}/sbom` | 80 |
| `GET /api/v1/threatintel/feeds` | 04, 17, 33 |
| `GET /api/v1/threatintel/iocs` | 04, 17, 173, 33 |
| `GET /api/v1/threatintel/status` | 04, 17, 33 |
| `GET /api/v1/threatintel/urls` | 33 |
| `GET /api/v1/tls/handshakes` | 89 |
| `GET /api/v1/tls/posture` | 89 |
| `GET /api/v1/tls/status` | 58 |
| `GET /api/v1/zones` | 31 |
| `GET /api/v1/zones/policies` | 31 |
| `GET /api/v1/zones/status` | 31 |
| `GET /healthz` | 01, 02, 07, 08, 11, 132, 43, 52, 55, 56, 58, 68, 99 |
| `GET /metrics` | 02, 07, 10, 105, 19, 22, 38, 40, 52, 64, 66, 67 |
| `GET /readyz` | 01, 02, 06, 07, 106, 13, 130, 132, 140, 141, 151, 152, 166, 170, 171, 177, 23, 37, 41, 56, 60, 61, 77, 78, 81, 83, 84, 86, 87, 88, 90, 91, 93 |
| `PATCH /api/v1/alerts/{id}/triage` | 25 |
| `PATCH /api/v1/ips/rules/{id}` | 13 |
| `POST /api/v1/agent/stop` | 167 |
| `POST /api/v1/alerts/triage` | 25 |
| `POST /api/v1/alerts/{id}/false-positive` | 25 |
| `POST /api/v1/attestation/activate-credential` | 170 |
| `POST /api/v1/captures/manual` | 49, 62 |
| `POST /api/v1/config/reload` | 150, 16, 26, 35, 99 |
| `POST /api/v1/config/{section}/validate` | 16 |
| `POST /api/v1/conntrack/flush` | 18 |
| `POST /api/v1/ddos/policies` | 15, 22 |
| `POST /api/v1/domains/blocklist` | 04 |
| `POST /api/v1/firewall/l7-rules` | 04, 29 |
| `POST /api/v1/firewall/rules` | 03, 07, 11, 26 |
| `POST /api/v1/ips/blacklist` | 55 |
| `POST /api/v1/lb/services` | 139, 16, 20, 44 |
| `POST /api/v1/lb/vips` | 37 |
| `POST /api/v1/lb/vips/grant` | 37 |
| `POST /api/v1/learning/sessions` | 138, 87 |
| `POST /api/v1/learning/sessions/{id}/stop` | 138 |
| `POST /api/v1/nat/nptv6` | 21, 50 |
| `POST /api/v1/netpol/replay` | 87 |
| `POST /api/v1/qos/classifiers` | 28 |
| `POST /api/v1/qos/pipes` | 28 |
| `POST /api/v1/qos/queues` | 28 |
| `POST /api/v1/ratelimit/rules` | 04, 14, 177 |
| `POST /api/v1/responses/manual` | 164, 48, 55 |
| `POST /api/v1/routing/gateways` | 32, 53 |
| `POST /api/v1/threatintel/feeds/refresh` | 33 |
| `POST /api/v1/trace` | 87 |
| `POST /api/v1/zones` | 31 |
| `POST /api/v1/zones/policies` | 31 |
| `PUT /api/v1/aliases/{id}/content` | 07, 16 |
| `PUT /api/v1/config/{section}` | 16 |

<!-- coverage:end -->

## Performance Test Scripts

### Resource Matrix Benchmark (`benchmark-resource-matrix.sh`)

Measures **CPU%** and **RSS** for each eBPF feature under different traffic volumes. Designed to be run on two VM sizes to compare how CPU vs RAM impacts performance.

```bash
# Run on current VM (auto-detects profile: "4vCPU-4GB", "8vCPU-8GB", etc.)
./scripts/benchmark-resource-matrix.sh

# Run in 2VM mode
./scripts/benchmark-resource-matrix.sh --2vm

# Custom duration and profile name
./scripts/benchmark-resource-matrix.sh --2vm --duration 30 --profile "4vCPU-4GB"

# Merge two profiles into a comparison table
./scripts/benchmark-resource-matrix.sh --merge report-4vcpu.json report-8vcpu.json
```

**Features tested individually:** firewall, firewall+ids, firewall+ratelimit, firewall+threatintel, firewall+conntrack, all-features.

**Traffic volumes:** idle (0), 100 Mbps (UDP), 1 Gbps (UDP).

**Single profile output:**

| Feature | Traffic | CPU % | RSS (MB) |
|---------|---------|------:|---------:|
| no-agent | idle | 0.0% | 0.0 |
| firewall | idle | 0.3% | 24.5 |
| firewall | 100mbps | 1.2% | 25.1 |
| firewall | 1gbps | 4.8% | 26.0 |
| all-features | 1gbps | 12.3% | 38.2 |

**Merged comparison output (two VM profiles):**

| Feature | Traffic | CPU % (4vCPU-4GB) | RSS MB (4vCPU-4GB) | CPU % (8vCPU-8GB) | RSS MB (8vCPU-8GB) |
|---------|---------|-------------------|--------------------|-------------------|--------------------|
| firewall | 1gbps | 4.8% | 26.0 | 2.1% | 25.8 |
| all-features | 1gbps | 12.3% | 38.2 | 6.5% | 37.9 |

*(Values above are examples - run the benchmark to get real numbers.)*

**Makefile targets:**

```bash
make bench-resource-matrix          # Local mode
make bench-resource-matrix-2vm      # 2VM mode
make bench-resource-merge F1=report1.json F2=report2.json  # Merge
```

### Performance Test Scripts

Three complementary performance test scripts measure agent overhead at different levels of realism.

### Intra-VM Tests (`perf-test-docker.sh`)

```bash
sudo ./scripts/perf-test-docker.sh [--mode binary|docker] [--quick] [--soak]
```

Runs inside a single machine (or VM) using a **veth pair** in a network namespace. Traffic is memory-to-memory (~200 Gbps baseline), so this measures pure eBPF overhead with near-zero network latency.

**Phases:**

1. **Baseline** -- No agent, raw veth throughput
2. **Alert mode** -- Full agent stack observing traffic (no blocking)
3. **Block mode** -- Firewall actively blocking ports 9999/7777
4. **Domain isolation** -- Firewall-only and ratelimit-only overhead comparison
5. **API benchmarks** -- REST API latency under load (`hey`)
6. **Soak test** -- 10-minute sustained load with RSS leak detection (optional)

**Thresholds:** > 5 Gbps TCP, > 2 Gbps UDP, < 200 us ICMP, < 30% CPU, < 256 MB RSS

### Binary vs Docker Comparison (`perf-test-vagrant.sh`)

```bash
./scripts/perf-test-vagrant.sh [--quick] [--skip-provision]
```

Boots a Vagrant VM, runs `perf-test-docker.sh` twice (binary mode then Docker mode), and prints a side-by-side comparison table with overhead percentages.

### Host-to-VM Tests (`perf-test-host-to-vm.sh`)

```bash
./scripts/perf-test-host-to-vm.sh [--mode binary|docker|both] [--quick] [--soak]
```

The most realistic topology: traffic crosses a **VirtualBox host-only network** (192.168.56.0/24) from the host machine to the VM. Measures real cross-host overhead including NIC driver and hypervisor.

```
Host (192.168.56.1)                      Vagrant VM (192.168.56.10)
├── iperf3 -c 192.168.56.10 ──────────> iperf3 -s (port 5201)
├── hping3 -S 192.168.56.10 ──────────> agent XDP/TC on eth1
├── ping 192.168.56.10 ───────────────> agent
├── hey http://192.168.56.10:8080 ────> agent REST API
```

**Phases:** Baseline, Alert mode (with CPU/RSS from VM), Block mode (port verification), API benchmarks, Soak test (optional).

When `--mode both` (default), runs binary then Docker and prints a comparison table:

```
  Metric                          Binary          Docker          Overhead
  ------------------------------  --------------  --------------  ----------
  TCP throughput                  6621.94 Mbps    6459.38 Mbps    +2.5%
  UDP throughput                  7414.11 Mbps    6493.14 Mbps    +12.4%
  ICMP latency                    0.462 ms        0.436 ms        -5.6%
  RSS                             42300 KB        29940 KB        -29.2%
  API p99                         1.20 ms         1.70 ms         +41.7%
```

**Thresholds:** > 500 Mbps TCP, > 200 Mbps UDP, < 5 ms ICMP, < 256 MB RSS, < 100 ms API p99

**Reports:** JSON files at `/tmp/ebpfsentinel-host-perf-{mode}-TIMESTAMP.json`

**Requirements (host):** `vagrant`, `iperf3`, `ping`, `curl`, `jq`. Optional: `hping3` (sudo, for PPS/TCP latency), `hey` (API benchmarks).

## Kernel Matrix

The agent is run on every kernel release from the 6.18 floor to the newest
stable, plus the release under development, each booted from its
kernel.ubuntu.com mainline build. `kernels.toml` is the list: one entry per
release as major.minor, with a tier. The point release a run boots is the
newest one built for amd64 (the newest candidate for the release under
development), resolved when the run starts by
`scripts/check-kernel-matrix.py --resolve` and recorded in `matrix.md`.

| Tier | Kernels | What runs |
|---|---|---|
| `full` | the floor, every longterm release, the newest stable | in-kernel harness, every local suite, the 2-VM and 3-VM lanes; enterprise node1 local lane and multi-node lane |
| `load` | every other stable release in between | in-kernel harness, the datapath profile on the local lane; enterprise node1 local lane |
| `preview` | the release under development, on its newest candidate | the load tier, reported, never failing the run |

The in-kernel harness is the one `ebpf.yml` runs on a hosted runner: every
object through the verifier and `BPF_PROG_TEST_RUN`, a denied packet through
each step of a firewall reload, a trace touching no map, a signal to a task
making no syscall. On a mainline build suite 86 also holds every capability the
kernel alone decides to its `since` in `capabilities.json` (claim
`mainline-kernel`), since no vendor backport moves it there.

```bash
# The recorded run: full and load tiers, one kernel after the other on one agent VM
make test-kernel-matrix
# A subset, or the release candidate alone
make test-kernel-matrix KERNELS=6.18,7.3
make test-kernel-matrix TIERS=preview
# One kernel by hand
cd vagrant && AGENT_KERNEL="$(../scripts/check-kernel-matrix.py --resolve 6.19)" vagrant provision agent --provision-with kernel-mainline
# Back to the HWE kernel
cd vagrant && vagrant provision agent --provision-with kernel-mainline
# The enterprise agent on the same list
../../../ebpfsentinel-enterprise/tests/integration/scripts/run-kernel-matrix.sh
```

Results land in `target/kernel-matrix/<date>/`: per kernel the guest summary,
harness logs, TAP files and the `/api/v1/ebpf/kernel-features` answer, and
`matrix.md`. The VMs are destroyed at the end.

`scripts/check-kernel-matrix.py` holds the list to the agent (floor equal to
`kernel_probe.rs`, no release missing, floor, longterm and newest stable in the
full tier, every `since` a listed release) in `ci.yml`, and with `--online` to
kernel.org and kernel.ubuntu.com in `kernel-matrix.yml`, which runs the matrix
weekly on the vagrant runner. The same workflow boots every listed kernel on a
hosted runner too, under virtme-ng (`run-in-floor-vm.sh run --kernel`), and runs
the in-kernel harness on it (`kernel-matrix-guest.sh <build> harness <out>`):
the verifier and BPF_PROG_TEST_RUN are answered for on every kernel whether or
not a vagrant runner is registered, the suites only where one is. A new stable, longterm or candidate release fails
the online check until it is listed; a new point release needs no edit, the
next run boots it.

## Config Fixtures

All fixtures use `__PLACEHOLDER__` tokens substituted at runtime:

| Placeholder            | Substituted with                                                |
| ---------------------- | --------------------------------------------------------------- |
| `__INTERFACE__`        | Network interface name (e.g., `veth-ebpf0`, `eth1`)             |
| `__DATA_DIR__`         | Temporary data directory for audit/redb storage                 |
| `__EBPF_DIR__`         | eBPF program directory path                                     |
| `__WHITELIST_SUBNET__` | IPS whitelist CIDR (e.g., `10.200.0.0/24` or `192.168.56.0/24`) |

| Config                            | Use case                                                         |
| --------------------------------- | ---------------------------------------------------------------- |
| `config-minimal.yaml`             | Smoke tests -- firewall only on loopback                         |
| `config-full.yaml`                | Full feature integration -- all domains enabled                  |
| `config-invalid.yaml`             | Negative test -- malformed YAML (duplicate port)                 |
| `config-auth-jwt.yaml`            | JWT/OIDC authentication tests                                    |
| `config-tls.yaml`                 | TLS termination (port 8443)                                      |
| `config-docker-test.yaml`         | Docker smoke tests (loopback, minimal features)                  |
| `config-docker-perf.yaml`         | Docker overhead/stress tests (host networking)                   |
| `config-ebpf-firewall.yaml`       | Firewall scenario tests (block mode, CIDR rules)                 |
| `config-ebpf-ids.yaml`            | IDS scenario tests (alert mode, threshold detection)             |
| `config-ebpf-ips.yaml`            | IPS scenario tests (auto-blacklist, whitelist bypass)            |
| `config-ebpf-ratelimit.yaml`      | Rate limit tests (token bucket, per-rule rates)                  |
| `config-ebpf-threatintel.yaml`    | Threat intel scenario tests (IOC blocking, feeds)                |
| `config-ebpf-conntrack.yaml`      | Connection tracking tests (state tracking, flush)                |
| `config-ebpf-dns.yaml`            | DNS intelligence tests (cache, blocklist, reputation)            |
| `config-ebpf-loadbalancer.yaml`   | Load balancer tests (XDP service CRUD, backend selection)        |
| `config-ebpf-nat.yaml`            | NAT tests (SNAT/DNAT rules, conntrack co-dependency)             |
| `config-ebpf-ddos.yaml`           | DDoS/scrub tests (flood detection, policy enforcement)           |
| `config-ebpf-scrub.yaml`          | Packet scrub tests (fragmentation, metrics)                      |
| `config-ebpf-alert-e2e.yaml`      | Alert end-to-end pipeline tests                                  |
| `config-ebpf-hot-reload.yaml`     | Hot-reload tests (SIGHUP with rule changes)                      |
| `config-ebpf-dlp.yaml`            | DLP scenario tests (pattern matching, mode)                      |
| `config-ebpf-benchmark.yaml`      | eBPF map operation benchmark config                              |
| `config-perf-alert.yaml`          | Performance -- all domains, alert mode (observe only)            |
| `config-perf-block.yaml`          | Performance -- all domains, block mode (ports 9999/7777 denied)  |
| `config-perf-firewall-only.yaml`  | Perf isolation -- firewall domain only                           |
| `config-perf-ratelimit-only.yaml` | Perf isolation -- ratelimit domain only                          |
| `docker-compose-test.yml`         | Docker smoke test compose (loopback, BTF mounts)                 |
| `docker-compose-perf.yml`         | Docker overhead test compose (host networking, privileged)       |

## Attacker Toolkit

The attacker VM (192.168.56.20) is provisioned with a complete L3-L7
attack and load-generation toolkit so suites can run reproducibly
without per-suite installs.

| Tool | Purpose |
|---|---|
| `pktgen` (kmod) | >1 Mpps L4 floods (loaded via `/etc/modules-load.d/pktgen.conf`) |
| `MHDDoS` (`/opt/MHDDoS/.venv`) | L7 multi-method: GET/POST/STRESS/BYPASS/SLOW/TLS/UDP/SYN |
| `slowhttptest` | Slowloris / RUDY / slowread |
| `scapy` (`/opt/scapy-venv`) | Custom packet crafting, amplification simulation |
| `nping` | Fine-grained packet crafting (from `nmap`) |
| `t50` | Multi-protocol stress |
| `hyenae-ng` | L2 attack crafting |
| `wrk`, `vegeta`, `k6` | HTTP load generators with different profiles |
| `dnsperf` | DNS load |
| `mitmproxy` (`/opt/mitmproxy-venv`) | TLS MITM (enterprise DLP MITM suite) |
| `hydra`, `ncrack` | SSH / HTTP brute-force |
| `nuclei` | Template-based attack/scan patterns |
| `dnscrypt-proxy`, `cloudflared` | DoH / DoT clients (DNS detection suite) |

Pinned versions live in
[`vagrant/provision/TOOL_VERSIONS.md`](vagrant/provision/TOOL_VERSIONS.md).
MHDDoS is vendored as a git submodule at
[`vendor/MHDDoS`](vendor/) (GPL-3.0, runtime fork only - see
[`vendor/README.md`](vendor/README.md)).

```bash
# Verify the toolkit on a running attacker VM
vagrant ssh attacker -c \
    'bash /home/vagrant/ebpfsentinel/tests/integration/vagrant/provision/attacker_tools_check.sh'

# Initialize the MHDDoS submodule on a fresh checkout (host side)
git submodule update --init --depth 1 --recursive \
    tests/integration/vendor/MHDDoS
```

The provisioner runs `attacker_tools_check.sh` at the tail of
`setup-attacker.sh`; a failed check aborts the VM boot so a broken
toolkit cannot quietly mask a test failure.

## 2-VM Topology (Recommended)

The recommended way to run eBPF integration tests. Uses two VMs connected over a VirtualBox private network -- no root permissions needed on the developer machine.

```
Developer Machine (host)
│
├── make test-2vm          # Orchestrates everything
│
└── VirtualBox Private Network (192.168.56.0/24)
    │
    ├── Agent VM (192.168.56.10)          Attacker VM (192.168.56.20)
    │   ├── ebpfsentinel-agent            ├── bats test runner
    │   ├── eBPF programs (XDP/TC)        ├── hping3, ncat, iperf3
    │   ├── iperf3 server (:5201)         ├── SSH access to agent VM
    │   ├── Docker (for comparison)       └── grpcurl, curl, jq
    │   └── 4 CPU / 4 GB RAM                 2 CPU / 2 GB RAM
```

### Quick Start (2-VM)

```bash
# First time: boot both VMs and run all suites
make test-2vm

# Run only eBPF scenario suites (11-14, 18-24)
make test-2vm-ebpf

# Run a single suite
make test-2vm-suite SUITE=11

# Build Docker image on host and push to agent VM
make docker-push-agent

# Build without cache and push
make docker-push-agent-nocache

# Push existing image only (skip build)
make docker-push-agent-only

# Binary vs Docker performance comparison
make test-2vm-perf-comparison

# Quick perf comparison (~10 min)
make test-2vm-perf-comparison-quick

# SSH into VMs for manual debugging
make vagrant-ssh-agent
make vagrant-ssh-attacker
```

### How It Works

1. `vagrant up` provisions both VMs from a single Vagrantfile
2. The **agent VM** installs the agent binary, generates TLS certs/JWT keys, starts iperf3
3. The **attacker VM** generates an SSH key and copies it to the agent VM via `sshpass`
4. Tests run on the attacker VM with `EBPF_2VM_MODE=true`, which causes `ebpf_helpers.bash` to source `vm_helpers.bash`
5. `vm_helpers.bash` overrides `start_ebpf_agent` (SSH to agent VM), `create_test_netns` (no-op), and packet helpers (send directly over the network instead of through a netns)
6. Attack traffic goes to the agent's private address (192.168.56.10, `eth1`, where the datapath is attached), while SSH, scp and readings that must survive a blacklist go to its management address (`eth0`, `AGENT_CTL_IP`). The runners resolve that address from the Vagrant host, so a suite that gets the attacker blacklisted keeps its control session; without it the helpers fall back to the private address

### Docker Image Push

The `push-docker-image.sh` script builds the agent and warden images on the host machine, streams both to the agent VM via SSH and tags them there as `ebpfsentinel:latest` and `ebpfsentinel-warden:latest`. The Kubernetes suites (10, 134, 159, 160) load those into minikube and never build an image in the VM, where a Rust build fills the root filesystem before a cluster starts; without the pushed images they skip with `agent image not pushed` or `warden image not pushed`:

```bash
# Build + push (~8 min build, ~5s transfer)
bash scripts/push-docker-image.sh

# Build without Docker cache
bash scripts/push-docker-image.sh --no-cache

# Push existing images (skip build)
bash scripts/push-docker-image.sh --skip-build
```

Uses `docker save | gzip | ssh 'gunzip | docker load'` for efficient transfer.

### Performance Comparison

The `--perf-comparison` flag runs the performance benchmark twice on the agent VM: once with the native binary and once inside Docker. Results are saved to `/tmp/ebpfsentinel-2vm-perf-{binary,docker}.txt`.

## Legacy Single-VM

The single-VM setup is still available for simpler use cases.

```bash
make vagrant-up            # Create and provision VM
make vagrant-ssh           # SSH into VM
make vagrant-halt          # Stop VM
make vagrant-destroy       # Delete VM
```

**VM specs:** Ubuntu 24.04, 4 CPU, 4 GB RAM, VirtualBox (nested virt enabled).

**Provisioned software:** Rust (stable + nightly), Docker, Minikube, kubectl, BATS, grpcurl, iperf3, hping3, bpftool, ncat, stress-ng.

**Networks:**

- NAT (eth0) -- default Vagrant connectivity
- Host-only (eth1, 192.168.56.10) -- host-to-VM performance testing

**Port forwards:** 8080 (HTTP), 50051 (gRPC), 9090 (metrics), 8443 (TLS)

## Makefile Targets

### Test Execution

| Target                    | Description                  | Requirements         |
| ------------------------- | ---------------------------- | -------------------- |
| `test`                    | Run all suites locally       | agent binary         |
| `test-build-and-run`      | Build + run all suites       | Rust toolchain       |
| `test-vm`                 | Run all suites in Vagrant VM | Vagrant              |
| `test-suite SUITE=<name>` | Run a single suite           | agent binary         |
| `test-k8s`                | Kubernetes suite only        | Minikube             |
| `test-ebpf-scenarios`     | Suites 11-14, 18-24          | root, kernel >= 6.18 |
| `test-performance`        | Suite 15                     | root, kernel >= 6.18 |
| `test-ebpf-all`           | Suites 11-15                 | root, kernel >= 6.18 |
| `test-ebpf-vm`            | eBPF suites in Vagrant VM    | Vagrant              |

### 2-VM Topology

| Target                           | Description                             | Requirements |
| -------------------------------- | --------------------------------------- | ------------ |
| `test-2vm`                       | Run all suites via 2-VM topology        | Vagrant      |
| `test-2vm-suite SUITE=<num>`     | Run single suite in 2-VM mode           | Vagrant      |
| `test-2vm-ebpf`                  | eBPF scenario suites only               | Vagrant      |
| `test-2vm-perf`                  | Performance suites only                 | Vagrant      |
| `test-2vm-perf-comparison`       | Binary vs Docker perf comparison        | Vagrant      |
| `test-2vm-perf-comparison-quick` | Quick binary vs Docker comparison       | Vagrant      |
| `vagrant-2vm-up`                 | Start both VMs                          | Vagrant      |
| `vagrant-2vm-halt`               | Stop both VMs                           | Vagrant      |
| `vagrant-2vm-destroy`            | Destroy both VMs                        | Vagrant      |
| `vagrant-ssh-agent`              | SSH into agent VM                       | Vagrant      |
| `vagrant-ssh-attacker`           | SSH into attacker VM                    | Vagrant      |

### Docker Image

| Target                    | Description                                          | Requirements |
| ------------------------- | ---------------------------------------------------- | ------------ |
| `docker-push-agent`       | Build Docker image on host and push to agent VM      | Docker       |
| `docker-push-agent-nocache`| Build (no cache) and push Docker image to agent VM  | Docker       |
| `docker-push-agent-only`  | Push existing Docker image to agent VM (skip build)  | Docker       |

### Performance Tests

| Target                       | Description                              | Duration |
| ---------------------------- | ---------------------------------------- | -------- |
| `test-perf-docker`           | Full Docker perf test                    | ~15 min  |
| `test-perf-docker-quick`     | Quick Docker perf                        | ~3 min   |
| `test-perf-docker-soak`      | Docker soak test (leak detection)        | ~20 min  |
| `test-perf-vagrant`          | Binary vs Docker comparison in VM        | ~30 min  |
| `test-perf-vagrant-quick`    | Quick binary vs Docker                   | ~10 min  |
| `test-perf-host-to-vm`       | Host-to-VM over VirtualBox               | ~30 min  |
| `test-perf-host-to-vm-quick` | Quick host-to-VM                         | ~10 min  |

### Resource Matrix Benchmark

| Target                        | Description                                          | Duration |
| ----------------------------- | ---------------------------------------------------- | -------- |
| `bench-resource-matrix`       | CPU/RSS per feature x volume (local)                 | ~10 min  |
| `bench-resource-matrix-2vm`   | CPU/RSS per feature x volume (2VM)                   | ~10 min  |
| `bench-resource-merge F1= F2=`| Merge two profiles into comparison table             | instant  |

### Utilities

| Target  | Description                            |
| ------- | -------------------------------------- |
| `clean` | Remove temp files, stop running agents |
| `nuke`  | Destroy VM + clean all artifacts       |

## Design Patterns

- **Template substitution** -- Fixture configs use `__PLACEHOLDER__` tokens replaced by `prepare_ebpf_config()` at runtime, enabling the same config templates for veth, Docker, and VM topologies.
- **Skip guards** -- `require_root()`, `require_kernel()`, `require_tool()` functions skip tests gracefully on unsupported environments instead of failing. In 2-VM mode, `require_root` is bypassed since the agent runs remotely via SSH.
- **Triple launch strategy** -- eBPF tests try: (1) 2-VM mode via SSH when `EBPF_2VM_MODE=true`, (2) local binary, (3) `docker run --privileged` fallback.
- **Network isolation** -- Single-VM mode uses a veth pair in a network namespace (`10.200.0.0/24`). 2-VM mode uses the VirtualBox private network (`192.168.56.0/24`) for real cross-host testing.
- **JSON reports** -- Performance tests produce structured JSON reports (`/tmp/ebpfsentinel-*.json`) with metadata, per-phase measurements, threshold results, and a pass/fail verdict.
- **Exponential backoff** -- Agent readiness checks use `retry()` with configurable backoff (0.2s to 10s) to handle variable startup times.
- **Agent health gating** -- Benchmark tests use `_require_agent_alive()` (curl-based health check) to skip gracefully if the agent crashes mid-suite, avoiding cascading failures.
