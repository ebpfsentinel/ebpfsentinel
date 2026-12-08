# eBPFsentinel

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/ebpfsentinel-lockup-dark.svg">
    <img src="./assets/ebpfsentinel-lockup-light.svg" width="600" alt="eBPFsentinel">
  </picture>
</p>

<p align="center">
  <b>Network and host security for Linux 6.18+, in one eBPF agent that holds no capability, beside a small broker that keeps the ones the kernel will not delegate.</b><br>
  <b>Network</b> · firewall · workload firewall · NetworkPolicy · cluster IP at connect() · DDoS · rate limiting · NAT · load balancing · QoS<br>
  <b>Detection</b> · IDS/IPS with Suricata rules · threat intel · DNS security · DLP inside TLS · host rules · process and file watch · mass encryption kill<br>
  <b>Visibility</b> · service map · TCP health · kernel drop reasons · packet trace · flow export · SBOM · TPM evidence<br>
  <i>Free and open source. Packets dropped at XDP, before the network stack.</i>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-blue" alt="AGPL-3.0"></a>
  <img src="https://img.shields.io/badge/kernel-6.18%2B-informational" alt="Linux kernel 6.18+">
  <img src="https://img.shields.io/badge/arch-x86__64%20%7C%20aarch64-informational" alt="x86_64 and aarch64">
  <a href="https://docs.ebpfsentinel.io"><img src="https://img.shields.io/badge/docs-docs.ebpfsentinel.io-7c5cff" alt="Documentation"></a>
</p>

eBPFsentinel is an open source Linux agent: firewall, NAT, load balancing, DDoS mitigation, IDS/IPS and DLP, built on eBPF programs in the kernel.
It is written in Rust, and the 31 eBPF programs a host runs take their verdicts in the kernel:
an unwanted packet is dropped at XDP before the network stack, a TLS payload is read in the application's own
library without a proxy or a key, and a process is named, followed and stopped
from the kernel.

## Why eBPFsentinel

- **One agent, not a stack.** Firewall, IDS/IPS, DDoS, DLP, threat intel, NAT, QoS and host detection share one kernel pipeline and one configuration, instead of a rack of appliances or a pile of daemons each with its own parser and its own copy of the packet. Less to deploy, less to patch, less attack surface.
- **The verdict at the driver.** Unwanted traffic dies at XDP, before a socket, a copy or a context switch exists for it. What passes is inspected at TC without leaving the kernel: no sidecar hop, no packet copied to userspace on the fast path. About 1 to 2 µs of kernel time per packet with every feature on ([benchmarks](tests/perf/BENCHMARK-RESULTS.md)).
- **Network and host, from one vantage point.** One agent per node sees east-west and north-south traffic, and also the process behind each flow, the files it changes and the executables allowed to reach the network. No per-app instrumentation, no sidecar per workload.
- **Next to your CNI, not instead of it.** Kubernetes `NetworkPolicy` is enforced on the node's pods where Flannel or kubenet leave it unenforced, and the agent is tested beside Cilium and Calico.
- **Rootless by construction.** The agent loads its programs through a BPF token and holds zero `CAP_BPF` / `CAP_NET_ADMIN`; a small broker, the warden, keeps the few operations the kernel will not delegate. The domain, ports, application and agent crates are `#![forbid(unsafe_code)]`.
- **Free, with its limits stated.** Every engine below is in this repository under AGPL-3.0, on as many hosts as you like. A few stop at a ceiling stated in the [comparison table](#oss-vs-enterprise); the commercial layer lifts them and adds fleet, investigation and compliance on top.

## What it does

A snapshot of the capabilities below - see the [Features guide](https://docs.ebpfsentinel.io/features/overview) for the full reference on each engine.

### Network Security & Control

| Feature | Summary |
|---------|---------|
| **DDoS Mitigation** | SYN cookies and SYN, ICMP and UDP flood detection at XDP, attacks dropped before the TCP stack sees them |
| **Stateful Firewall** | L3/L4 filtering with conntrack, GeoIP, zones, schedules, shadow rules, VLAN and QinQ, each rule with its description and hit count |
| **Workload Firewall** | Rules naming an executable, a systemd unit, a cgroup or a container, decided at `connect()`, `sendmsg()` and `bind()` |
| **Executables Allowed on the Network** | Only listed executables open internet sockets, decided in the kernel where the BPF LSM is on at boot (`ebpfsentinel-agent ebpf host-check` answers per host) |
| **Kubernetes NetworkPolicy** | Standard `NetworkPolicy` enforced on the node's pods through cgroup hooks where the CNI leaves it unenforced (Flannel, kubenet), no CRD |
| **Cluster IP at connect()** | An opted-in pod's connection to a Service address sent straight to a ready backend, without kube-proxy's NAT |
| **L7 Filtering** | Protocol-aware rules on HTTP, TLS/SNI, gRPC, SMTP, FTP and SMB, matched on the traffic the agent inspects; a deny on an HTTP/1 method, path or host or on a TLS SNI is refused in the kernel before the server reads the request |
| **L4 Load Balancer** | TCP, UDP and TLS passthrough with five algorithms: round-robin, weighted, ip-hash, least-conn and maglev |
| **Traffic Shaping (QoS)** | Bandwidth limits with ECN marking, EDT pacing, delay and loss emulation, and an egress ceiling per cgroup |
| **Rate Limiting** | Four algorithms, per-CPU and lock-free in the kernel, with per-country tiers and SYN cookie protection |
| **NAT** | SNAT, DNAT, masquerade, port forwarding, 1:1, NPTv6 and hairpin, translated in the kernel at TC |
| **Connection Tracking** | Kernel-side TCP, UDP and ICMP state machine, tracked in both directions, with timeout policies |
| **Traffic Normalization** | TTL, MSS and TCP flag scrubbing, IP ID randomization and DSCP rewriting, over IPv4 and IPv6 |
| **Policy Routing** | Several gateways with weighted selection, health checks and automatic failover |
| **Zone Segmentation** | Network zones (DMZ, LAN, WAN) with policies between them and isolation from one zone to another |
| **Interface Groups** | Named groups of interfaces to scope a rule to several NICs at once, floating rules included |
| **IP/Port Aliases** | Named address and port groups, reusable across firewall, IPS and DDoS rules, filled inline or from a URL |
| **IPv6 Dual-Stack** | IPv4 and IPv6 at parity in every eBPF program and engine, NDP-aware, with NPTv6 |

### Threat Detection & Response

| Feature | Summary |
|---------|---------|
| **IDS / IPS** | Native patterns and imported Suricata 8 rulesets read on the packet and the reassembled stream, the source blocked past a threshold |
| **Threat Intelligence** | Feeds by URL (STIX 2.1, CSV, JSON, plain lists) and a CrowdSec local API, matched live on addresses, domains and URLs |
| **DLP** | Built-in card, personal and credential patterns on TLS plaintext read from OpenSSL or BoringSSL, in alert mode (custom patterns and blocking from Professional) |
| **DNS Security** | Passive DNS capture, domain blocklists, behavioural reputation scoring and DoH/DoT detection |
| **Host Rules** | Rules written as intentions (`process.connects`, `file.changes`), refused in the kernel before the act where `bpf` is in `lsm=`, else the process stopped after it with `response.kill_process` |
| **Process Table** | Every fork, exec and exit with its container and chain of ancestors, so a pid becomes a name |
| **Process Detections** | Reverse shells, binaries with no file on disk and a server's unexpected descendant, read off the process tree |
| **File Watch** | Every change on whole filesystems with the process that made it, against a baseline of content, mode, owner and attributes |
| **Write Refusal** | A writer's write-open refused past a threshold under a data path before a byte is written, where the BPF LSM is on (ships in shadow) |
| **Mass Encryption** | A run encrypting many files recognised by agreeing signals and killed with its workers, stopped not undone (files written before the verdict are lost) |
| **Network Inventory** | Packet sockets, listening sockets and foreign eBPF programs on the network path, plus ports and processes hidden from `/proc` |
| **Installed Packages** | What the dpkg, rpm and Alpine databases list on the host and in every container, exported per root as CycloneDX or SPDX |
| **Self-Protection** | No other process detaches the agent's links or writes its maps, where the BPF LSM is on at boot, like the executables list |
| **TPM Evidence** | Every eBPF program load measured into a TPM PCR, and a quote a verifier checks off the node (TPM 2.0, off by default) |
| **Learning Mode** | A declared window of what each workload dialled, rendered back as workload firewall rules in observe mode |
| **MITRE ATT&CK Mapping** | Every alert tagged with its tactic and technique ID, filterable by either |
| **TLS Fingerprinting** | JA4 client fingerprints computed in the agent (FoxIO method, BSD 3-Clause); JA3 and JA3S matched by imported Suricata rules |
| **Network Cryptography** | Which flows negotiate a post-quantum hybrid, a classical curve or less than TLS 1.2, read off the handshakes without decrypting |
| **GeoIP Enforcement** | MaxMind country resolution shared by every engine: DDoS blocks, IPS ranges, rate limit tiers, L7 and IDS matching |
| **Automated Response** | Time-bounded block and throttle, manual or on up to three policies by severity, each saying whether it took effect |

### Operations

| Feature | Summary |
|---------|---------|
| **Container Awareness** | Every event named with its container and pod: Docker, Podman, containerd, CRI-O, LXC and Kubernetes |
| **Packet Trace** | One crafted packet run through the loaded programs, each saying what it decided and which rule decided it |
| **Kernel Drop Reasons** | Every packet the kernel drops, counted by its reason and the interface it was dropped on |
| **TCP Health Per Edge** | Retransmissions, resets and failed connections counted per pair of services |
| **Requests per Service** | Request rate, errors and duration per service for HTTP, Redis, PostgreSQL, MySQL and DNS, with no sidecar or instrumentation |
| **Service Map** | Who called whom on the node, one edge per client, server, port and protocol, with its requests, errors and duration |
| **Flow Export** | The connection table as IPFIX, OTLP logs, syslog, CEF or JSON lines |
| **Hot Reload** | Rules updated and eBPF programs toggled without a restart, on SIGHUP, a file change or an API call |
| **Configuration Check** | A JSON Schema per section, and a section checked without writing it, each refusal with its key, line and column |
| **REST API** | OpenAPI 3.1 with Swagger UI, every domain covered, JWT or API key on each call |
| **gRPC Streaming** | Real-time alert subscriptions filtered by severity and component |
| **Prometheus Metrics** | Per-domain counters, histograms and gauges, plus the kernel-side counters of every eBPF program |
| **OTLP Export** | Alerts sent as OpenTelemetry Logs to any collector, over gRPC or HTTP |
| **Alert Pipeline** | Alerts routed to email, webhook, log or OTLP, with deduplication, throttling and a circuit breaker |
| **Audit Trail** | Every rule change with its actor and a before/after diff, kept under a retention policy |
| **Packet Capture** | libpcap capture with a BPF filter, started by hand or by an alert (one at a time, 60 s when an alert starts it) |
| **CLI** | Forty-eight subcommands reaching every API route, with `--output table\|json` and `--token` auth |
| **Authentication** | JWT, OIDC and API keys, with three fixed roles (admin, operator, viewer). Custom roles from Professional |
| **TLS 1.3** | rustls with aws_lc_rs and post-quantum hybrid key exchange (X25519MLKEM768), inbound and outbound |

## Architecture

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/ebpfsentinel-datapath-dark.svg">
    <img src="./assets/ebpfsentinel-datapath-light.svg" width="900"
         alt="A looping animation of the datapath. A packet arrives on the wire and is held at XDP in the network card driver, which is where the firewall verdict is taken: what is unwanted is dropped there, with no copy, no socket and no kernel stack, and what passes goes on to the TC programs for inspection, rewriting and metering, which take the verdicts that need the packet parsed first, then to the kernel stack and the application. In user space a DLP uprobe sits in the application's own TLS library, where the plaintext is. Every program reports through one ring buffer to the eBPFsentinel agent, one rootless Rust binary, which writes the next rule back into the eBPF maps and serves REST and gRPC for control and alerts. Under the agent sits the warden broker, which holds the capabilities the agent drops: it delegates the bpffs the agent loads its programs into, and answers for conntrack, routes and packet capture. A second band of eBPF programs watches the host rather than the packet: cgroup hooks decide each workload's connect, bind and sendmsg, BPF LSM hooks decide which executables reach the network and guard the agent's own programs, and tracepoints follow every fork, exec and exit and every packet the kernel drops, reporting to the same agent, which writes workload rules back.">
  </picture>
</p>

<details>
<summary><b>Every program and every tail call</b></summary>

```mermaid
flowchart TB
    subgraph kernel["Linux Kernel (32 eBPF programs)"]
        direction TB
        subgraph xdp["XDP - first hook on the receive path"]
            fw["xdp-firewall\n(stateful L3/L4)"]
            fw_rej["xdp-firewall-reject\n(TCP RST / ICMP)"]
            rl["xdp-ratelimit\n(DDoS / rate limit)"]
            rl_sc["xdp-ratelimit-syncookie\n(SYN cookie forge)"]
            lb["xdp-loadbalancer\n(L4 DNAT)"]
            vip["xdp-vip-announcer\n(VIP ARP reply)"]
            pass["xdp-pass\n(veth peer · test rig)"]
        end
        subgraph tc["TC - deep packet inspection & rewriting"]
            ct[tc-conntrack]
            scrub[tc-scrub]
            nat_i[tc-nat-ingress]
            nat_e[tc-nat-egress]
            ids[tc-ids]
            ti[tc-threatintel]
            dns[tc-dns]
            qos[tc-qos]
        end
        uprobe["uprobe-dlp\n(SSL/TLS intercept)"]
        crypto["uprobe-crypto\n(crypto library calls, counted)"]
        drops["tracepoint-drop-reason\n(why the kernel dropped a packet)"]
        tcphealth["tracepoint-tcp-health\n(retransmits and resets per edge)"]
        subgraph off_wire["Off the wire - who, not what"]
            attr["cgroup-attribution\n(connect/bind/sendmsg + sock_ops)"]
            wl["cgroup-workload-firewall\n(connect/sendmsg/bind verdict)"]
            proc["tracepoint-process\n(execve / exit)"]
            sig["tracepoint-signal\n(stop an armed process)"]
            lsm["lsm-exec-network\n(listed executables only)"]
            digest["lsm-exec-digest\n(executable SHA-256 from IMA at exec)"]
            guard["lsm-bpf-guard\n(the agent's maps and links are its own)"]
            loadguard["lsm-bpf-load-guard\n(warden-loaded: a token load passes only signed)"]
            tamper["lsm-tamper-guard\n(no unsigned stop, trace or unpin; licensed)"]
            wref["lsm-write-refusal\n(a writer past a count under watched directories)"]
            hrefuse["lsm-host-refuse\n(host rules refused at exec, connect, bind, chroot, setuid, module, ptrace, mount)"]
            redir["cgroup-connect-redirect\n(selected workloads to the TLS proxy)"]
            cip["cgroup-clusterip\n(opted-in workloads' cluster addresses at connect)"]
        end
    end

    packets(("Packets")) --> fw

    fw -- "PASS → slot 0" --> rl
    fw -- "REJECT → slot 1" --> fw_rej
    fw -- "PASS (no RL) → slot 2" --> lb
    fw -- "ARP VIP → slot 3" --> vip
    rl -- "SYN flood → slot 0" --> rl_sc
    rl -- "PASS → slot 1" --> lb
    fw_rej -- "XDP_TX" --> packets
    rl_sc -- "XDP_TX" --> packets
    lb -- "XDP_TX / REDIRECT" --> packets
    vip -- "XDP_TX" --> packets

    fw -- "XDP_PASS" --> tc
    tc --- uprobe
    attr -. "socket cookie, five-tuple" .-> uprobe

    subgraph agent["Userspace Agent (Rust)"]
        direction LR
        subgraph domain["Domain Engines"]
            de["Pure business logic\n(zero deps)"]
        end
        subgraph app["Application Services"]
            as["Use cases\n& orchestration"]
        end
        subgraph adapters["Adapters"]
            ebpf_a["eBPF maps\n& events"]
            http["REST API\n(Axum)"]
            grpc["gRPC\n(tonic)"]
            store["Storage\n(redb)"]
            otlp["OTLP exporter\n(alerts as logs)"]
        end
    end

    xdp -- "RingBuf / Maps" --> ebpf_a
    tc -- "RingBuf / Maps" --> ebpf_a
    uprobe -- "RingBuf" --> ebpf_a
    crypto -- "Maps" --> ebpf_a

    ebpf_a --> as
    as --> de
    http --> as
    grpc --> as
    store --> as

    cli(("CLI")) --> http
    swagger(("Swagger UI")) --> http
    prom(("Prometheus")) --> http
    alerts(("Alert clients")) --> grpc
    as --> otlp
    otlp --> otel(("OTLP collector"))
```

</details>

## Quick start

### See it work first, in one command

Before installing anything on a host you care about, run the lab. It builds a
network of its own on a bridge named `esdemo0`, touches no uplink of yours,
asks nothing of you and signs you up to nothing. It comes from the release,
like every other artifact:

```bash
curl -fsSLO https://github.com/ebpfsentinel/ebpfsentinel-release/releases/latest/download/ebpfsentinel-demo.tar.gz
tar xzf ebpfsentinel-demo.tar.gz && cd ebpfsentinel-demo
sudo ./demo.sh up
sudo ./demo.sh agent status
sudo ./demo.sh down
```

The lab is pinned to the release it was downloaded with, and its checksum and
signature are in that release's `ebpfsentinel-SHA256SUMS`. From a checkout of this
repository the same lab is `demo/`, and `sudo ./demo.sh up --local` builds the
agent from your working tree instead of pulling the published image.

What it shows, with the commands in the
[tutorials](https://docs.ebpfsentinel.io/tutorials):
a SYN flood stopped and its source blocked, a card number caught inside TLS
without a proxy and without a key, and a workload cut off for calling an AI
provider. `demo/gitops/gitops.sh up` runs the same agent as a fleet driven by
Argo CD, where a rule arrives through a commit and leaves through a revert.
Details, host requirements and the lab's own addresses are in
[`demo/README.md`](demo/README.md).

### Install for real

**Requirements:** Linux kernel 6.18+ on x86_64 or aarch64, with BTF (`CONFIG_DEBUG_INFO_BTF=y`). The floor is the first release that verifies a signed BPF program, and the kernel of Ubuntu 26.04, Ubuntu 24.04 HWE, Talos 1.12, EKS AL2023, GKE COS 133 and the AKS Ubuntu 26.04 node image; **BPF token delegation** is what lets the agent load its eBPF programs with zero `CAP_BPF` / `CAP_NET_ADMIN` (rootless).

Pick the path that matches the host. The first four install signed release artifacts, and all five run the same two processes: the rootless agent and the warden broker.

<details>
<summary><b>Debian, Ubuntu, Fedora, RHEL - package repository</b></summary>

The shortest path onto a Linux host, and the one that upgrades and removes
through the mechanism the host already runs. The packages are release
artifacts, built for amd64 and arm64 and covered by the release's signed
`ebpfsentinel-SHA256SUMS`.

```bash
# Debian, Ubuntu
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://ebpfsentinel.github.io/ebpfsentinel-release/ebpfsentinel.gpg \
  | sudo tee /etc/apt/keyrings/ebpfsentinel.gpg > /dev/null
echo "deb [signed-by=/etc/apt/keyrings/ebpfsentinel.gpg] https://ebpfsentinel.github.io/ebpfsentinel-release/apt stable main" \
  | sudo tee /etc/apt/sources.list.d/ebpfsentinel.list
sudo apt-get update && sudo apt-get install ebpfsentinel

# Fedora, RHEL and derivatives
sudo rpm --import https://ebpfsentinel.github.io/ebpfsentinel-release/ebpfsentinel.asc
sudo curl -fsSL -o /etc/yum.repos.d/ebpfsentinel.repo \
  https://ebpfsentinel.github.io/ebpfsentinel-release/ebpfsentinel.repo
sudo dnf install ebpfsentinel
```

Installing starts nothing: the shipped configuration cannot guess which
interfaces to watch. Three host profiles ship beside it - a home router, a k3s
node, a Proxmox host - and the first start is a copy and two edits:

```bash
sudo cp /usr/share/ebpfsentinel/profiles/home-router.yaml /etc/ebpfsentinel/config.yaml
sudo $EDITOR /etc/ebpfsentinel/config.yaml      # the interface names
sudo systemctl enable --now ebpfsentinel-warden ebpfsentinel
```

Removing is `apt-get remove` or `dnf remove`, `apt-get purge` to drop the
configuration and the state with it. Either way both units are stopped and the
eBPF programs are detached from every interface. A single `.deb` or `.rpm`
verified against the release signing identity, the installed paths, the
upgrade behaviour and the NixOS module are in the
[packages guide](https://docs.ebpfsentinel.io/operations/deployment/packages).

</details>

<details>
<summary><b>Docker Compose - rootless agent and warden</b></summary>

The agent loads eBPF **exclusively** through a BPF token - never `CAP_BPF`, never `--privileged`. The deployment is two containers, neither run with `--privileged`: the `warden` broker, which holds a named capability set, and the rootless `agent`, sharing a control socket. `docker compose up` wires both:

```bash
REL=<release>      # the release tag, without its v
VER=<version>      # the agent's own version, named in that release's notes
ARCH=amd64         # or arm64
BASE=https://github.com/ebpfsentinel/ebpfsentinel-release/releases/download/v$REL
mkdir ebpfsentinel && cd ebpfsentinel
for f in compose.yaml ebpfsentinel-agent.json "ebpfsentinel-${VER}-linux-${ARCH}.tar.gz" \
         ebpfsentinel-SHA256SUMS{,.sig,.crt}; do
  curl -fsSLO "$BASE/$f"
done
# Verify ebpfsentinel-SHA256SUMS with cosign as in the tarball section below, then:
sha256sum --ignore-missing -c ebpfsentinel-SHA256SUMS

# The compose file mounts ./ebpfsentinel.yaml: take the reference configuration
# (or one of the profiles beside it) out of the release tarball, name your
# interfaces in it, and give it to the agent's uid, which rejects a
# world-readable file:
tar xzf "ebpfsentinel-${VER}-linux-${ARCH}.tar.gz" --strip-components=1 \
  "ebpfsentinel-${VER}-linux-${ARCH}/ebpfsentinel.yaml"
$EDITOR ebpfsentinel.yaml                    # agent.interfaces
sudo chown 65534:65534 ebpfsentinel.yaml && sudo chmod 640 ebpfsentinel.yaml

docker compose up -d        # starts the warden broker + the agent
docker compose logs -f
```

The compose file of a release names that release's images, so upgrading is
fetching the next release's `compose.yaml` and seccomp profile; the
configuration stays yours, and no checkout is involved.

The capabilities are held by the `warden` broker (bpffs delegation, conntrack/routes, the pcap pool + ARP); the agent drops every capability - it self-unshares a user namespace and loads its own eBPF through the token. See the [BPF token guide](https://docs.ebpfsentinel.io/operations/deployment/bpf-token) for the systemd and Kubernetes paths and the full capability matrix.

</details>

<details>
<summary><b>Kubernetes - Helm chart</b></summary>

The chart is published as an OCI artifact beside the images of each release,
and needs Kubernetes 1.30 or later. It runs the warden and the agent as two
containers of one DaemonSet pod, sharing the broker socket:

```bash
helm install ebpfsentinel oci://ghcr.io/ebpfsentinel/charts/ebpfsentinel \
  --version <version> \
  --namespace ebpfsentinel --create-namespace \
  --set agent.interfaces='{eth0}'
```

`agent.interfaces` names the node's own interfaces, since the pod runs on the
host network. Values, upgrades, admission policies and the CNI coexistence
matrix are in the
[Kubernetes guide](https://docs.ebpfsentinel.io/operations/deployment/kubernetes).

</details>

<details>
<summary><b>Any Linux host - signed tarball</b></summary>

For a host that carries no third-party repository. Every artifact comes from
the [release](https://github.com/ebpfsentinel/ebpfsentinel-release/releases),
which also says which operator and dashboard versions it was tested with. The
tarball ships the agent, the warden, prebuilt eBPF objects, both systemd units,
the profiles and an `install.sh`:

```bash
REL=<release>      # the release tag, without its v
VER=<version>      # the agent's own version, named in that release's notes
BASE=https://github.com/ebpfsentinel/ebpfsentinel-release/releases/download/v$REL
curl -fsSLO "$BASE/ebpfsentinel-${VER}-linux-amd64.tar.gz"
curl -fsSLO "$BASE/ebpfsentinel-SHA256SUMS"
curl -fsSLO "$BASE/ebpfsentinel-SHA256SUMS.sig"
curl -fsSLO "$BASE/ebpfsentinel-SHA256SUMS.crt"

cosign verify-blob \
  --certificate ebpfsentinel-SHA256SUMS.crt \
  --signature ebpfsentinel-SHA256SUMS.sig \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/ebpfsentinel/ebpfsentinel-release/\.github/workflows/sign-blob\.yml@refs/tags/v.*$' \
  --certificate-github-workflow-repository ebpfsentinel/ebpfsentinel-release \
  ebpfsentinel-SHA256SUMS
sha256sum --ignore-missing -c ebpfsentinel-SHA256SUMS

tar xzf "ebpfsentinel-${VER}-linux-amd64.tar.gz"
cd "ebpfsentinel-${VER}-linux-amd64"
sudo ./install.sh            # installs to /usr/local, wires up both systemd units
```

`cosign verify-blob` says the checksum file came from this project's release
workflow at a tag; `sha256sum -c` says the file on disk is the one it names.
`sudo /usr/local/share/ebpfsentinel/uninstall.sh [--purge]` reverses the
install. Each release also carries a dual-signed inventory of every binary hash
and image digest, checkable with `policy/verify.sh` from the same release.

</details>

<details>
<summary><b>Build from source - contributors</b></summary>

For contributors and for reading the code. A local build produces eBPF objects nobody signed, so it is not what a published install path uses.

The userspace agent builds on **stable**; the eBPF kernel programs need a **nightly** toolchain, pinned to a date in `crates/ebpf-programs/rust-toolchain.toml` and passed to cargo by `cargo xtask` (`bpfel` target). Install Rust via [rustup](https://rustup.rs):

```bash
cargo build --release        # agent + warden broker (stable)
cargo xtask ebpf-build        # eBPF programs (the pinned nightly)

# eBPF loads only through a BPF token (a user-namespace feature). The
# `warden` broker (bpffs delegation, conntrack, routes, ARP, pcap) runs alongside
# the agent, which self-unshares a user namespace and loads its own eBPF through
# the token - never CAP_BPF, never as root: started as root it drops to 65534
# first, the uid the broker serves by default. Start the broker, then the agent
# in a mount namespace with a tmpfs on /sys/fs/bpf, where it creates the
# directory the delegated bpffs is mounted on. The broker answers only what the
# configuration uses, written by the agent binary before it starts:
sudo chown 65534 config/ebpfsentinel.yaml && sudo chmod 640 config/ebpfsentinel.yaml
sudo mkdir -p /run/ebpfsentinel
sudo ./target/release/ebpfsentinel-agent --config config/ebpfsentinel.yaml warden-policy \
  --output-file /run/ebpfsentinel/warden-policy.json
sudo ./target/release/warden serve /run/ebpfsentinel/warden.sock \
  --policy /run/ebpfsentinel/warden-policy.json &
sudo unshare --mount --propagation private sh -c \
  'mount -t tmpfs -o mode=1777 tmpfs /sys/fs/bpf && exec "$@"' sh \
  env EBPFSENTINEL_WARDEN_SOCK=/run/ebpfsentinel/warden.sock \
  ./target/release/ebpfsentinel-agent --config config/ebpfsentinel.yaml
```

The systemd install (`dist/install.sh`) wires this as two units - `ebpfsentinel-warden.service` (broker) + `ebpfsentinel.service` (agent, as its own `ebpfsentinel` user) - mirroring the Docker split.

</details>

### Minimal config

Only the interface is required:

```yaml
agent:
  interfaces: [eth0]
```

### Verify it's running

```bash
curl http://127.0.0.1:8080/healthz     # liveness probe, answers without a key
```

Every other route authenticates. With no method configured, the agent drew a
key at first start and kept it in its state directory, readable by the agent's
user alone and never written to the log. The directory is somewhere else on
each install path:

```bash
# Package, tarball or source build: the state directory is on the host
export EBPFSENTINEL_TOKEN=$(sudo cat /var/lib/ebpfsentinel/auth/api-key)

# Docker Compose: the state directory is the ebpfsentinel-state volume
export EBPFSENTINEL_TOKEN=$(sudo cat "$(docker volume inspect -f '{{.Mountpoint}}' ebpfsentinel_ebpfsentinel-state)/auth/api-key")

# Helm, with no auth.existingSecret: each node keeps its own key, at
# /var/lib/ebpfsentinel/k8s/<namespace>/<release>/auth/api-key on the node
export EBPFSENTINEL_TOKEN=$(kubectl debug node/<node> -q -i --profile=sysadmin --image=busybox -- cat /host/var/lib/ebpfsentinel/k8s/ebpfsentinel/ebpfsentinel/auth/api-key)
# Helm, with auth.existingSecret: the key is that Secret's
export EBPFSENTINEL_TOKEN=$(kubectl -n ebpfsentinel get secret <secret> -o jsonpath='{.data.api-key}' | base64 -d)
```

```bash
ebpfsentinel-agent status              # agent + per-engine status, reads the variable
curl -H "X-API-Key: $EBPFSENTINEL_TOKEN" http://127.0.0.1:8080/api/v1/firewall/rules
```

Run beside the agent, the command line finds the key by itself:
`docker compose exec agent ebpfsentinel-agent status` and
`kubectl -n ebpfsentinel exec ds/ebpfsentinel -c agent -- ebpfsentinel-agent status`
need no variable.

The control plane is shut by default: it authenticates, and it stays on
loopback unless TLS is configured. Both are one setting away from being opened
deliberately, and neither can be opened by accident.

See the [Getting Started guide](https://docs.ebpfsentinel.io/getting-started/quickstart) for detailed setup instructions.

## Documentation

Full documentation is at [docs.ebpfsentinel.io](https://docs.ebpfsentinel.io):

| Section | Description |
| ------- | ----------- |
| [Getting Started](https://docs.ebpfsentinel.io/getting-started/quickstart) | Installation, prerequisites, first run |
| [Features](https://docs.ebpfsentinel.io/features/overview) | Detailed feature guides (firewall, IDS, DLP, ...) |
| [Configuration](https://docs.ebpfsentinel.io/configuration/overview) | YAML reference for all sections |
| [Architecture](https://docs.ebpfsentinel.io/architecture/overview) | Hexagonal/DDD design, eBPF pipeline, data flow |
| [Kernel Reference](https://docs.ebpfsentinel.io/kernel/overview) | eBPF programs, maps, helpers, pipeline |
| [Hot Reload](https://docs.ebpfsentinel.io/operations/hot-reload) | Dynamic eBPF program loading/unloading |
| [REST API](https://docs.ebpfsentinel.io/api-reference/rest-api) | All endpoints with request/response formats |
| [gRPC API](https://docs.ebpfsentinel.io/api-reference/grpc-api) | Alert streaming service |
| [CLI Reference](https://docs.ebpfsentinel.io/cli-reference/) | All commands and options |
| [Prometheus Metrics](https://docs.ebpfsentinel.io/api-reference/prometheus-metrics) | Metric names and labels |
| [Deployment](https://docs.ebpfsentinel.io/operations/deployment/docker) | Docker, Kubernetes, binary |
| [Security](https://docs.ebpfsentinel.io/architecture/security-model) | TLS, auth, hardening |
| [Development](https://docs.ebpfsentinel.io/development/building) | Building, testing, contributing |
| [Examples](https://docs.ebpfsentinel.io/examples/) | Real-world deployment scenarios |

Per-feature configuration examples are in [`config/examples/`](config/examples/).

The changelog is kept with the releases rather than here, so the whole product's history reads in one place: [`ebpfsentinel-release/changelogs/ebpfsentinel.md`](https://github.com/ebpfsentinel/ebpfsentinel-release/blob/main/changelogs/ebpfsentinel.md).

## Compatibility

Linux only, kernel **6.18 or later with BTF**, on x86_64 and aarch64. Ubuntu 26.04, Ubuntu 24.04 with its HWE kernel, Debian 13 with backports, Fedora, Alpine 3.23+, Arch, NixOS, Talos, and managed nodes on EKS, GKE and AKS with a 6.18 image are covered; `ebpfsentinel-agent ebpf host-check` answers for a given host.

Distribution by distribution, managed node images, the BPF LSM, deployment modes and container runtimes: [`COMPATIBILITY.md`](COMPATIBILITY.md).

## OSS vs Enterprise

The **open-source agent** is complete on its own: every engine listed above, the
REST and gRPC APIs, the CLI, authentication and observability, on as many hosts
as you like, and nothing in it phones a licence server. A release build sends
one anonymous heartbeat every 30 minutes, on by default: an installation
identifier (a keyed one-way hash of `/etc/machine-id`, random where there is
none), the agent version and the load state of each eBPF program, nothing else.
`telemetry.enabled: false` or `EBPFSENTINEL_TELEMETRY_DISABLE` set to any value
switches it off ([what is sent](https://docs.ebpfsentinel.io/configuration/telemetry)).
A few engines stop at a ceiling the agent states when a configuration crosses it:
three automatic response policies, one alert-triggered capture of at most 60 s,
DLP in alert mode on its built-in card, national identifier and credential
patterns, and three fixed roles. The paid tiers lift them, as the table says.

The **commercial layer** (`ebpfsentinel-enterprise`, the web console and the
Kubernetes operator) is for running a fleet, investigating across it and proving
it to an auditor. It comes in three tiers, each containing the one before it:

| | OSS | Professional | Enterprise | Critical |
| --- | :---: | :---: | :---: | :---: |
| *Built for* | *Anyone* | *A platform team on Kubernetes* | *A team running a SOC* | *Regulated estates, providers* |
| **Every engine of the agent**, unlimited hosts | Yes | Yes | Yes | Yes |
| Custom roles, DLP custom patterns and block mode (OSS: three fixed roles, alert mode on the built-in patterns) |  | Yes | Yes | Yes |
| Commercial licence instead of AGPL obligations |  | Yes | Yes | Yes |
| Web console: entity pages, process tree, fleet service map, rule replay |  | Yes | Yes | Yes |
| Kubernetes operator |  | Yes | Yes | Yes |
| Fleet inventory, drift and exposure across nodes |  | Yes | Yes | Yes |
| Advanced RBAC, offline licence activation |  | Yes | Yes | Yes |
| Advanced DLP (Vectorscan, custom patterns, block mode) |  | Yes | Yes | Yes |
| Application attack detection, per-protocol policies |  | Yes | Yes | Yes |
| Signed detection content, with a rollback |  | Yes | Yes | Yes |
| Scanner findings ranked by what the host runs and exposes |  | Yes | Yes | Yes |
| Compliance reports (PCI-DSS, HIPAA, GDPR, SOC 2, NIS2, DORA, SecNumCloud, HDS) |  | Yes | Yes | Yes |
| Bare-metal LoadBalancer over ARP or BGP |  | Yes | Yes | Yes |
| Cases, hunting, false-positive suppressions |  |  | Yes | Yes |
| SIEM connectors (10) and Sigma rules |  |  | Yes | Yes |
| TAXII 2.1 and MISP feeds, retroactive matching |  |  | Yes | Yes |
| ML anomaly detection with a signed base model |  |  | Yes | Yes |
| TLS intelligence and post-quantum readiness |  |  | Yes | Yes |
| Extended TLS libraries and L7 parsers |  |  | Yes | Yes |
| AI, LLM and MCP traffic security |  |  | Yes | Yes |
| Response orchestration, process response, workload quarantine |  |  | Yes | Yes |
| Unlimited response policies, concurrent and ring-buffer captures (OSS: three policies, one 60 s capture) |  |  | Yes | Yes |
| Tamper-protected agent, stopped only by a signed order |  |  | Yes | Yes |
| Network forensics and incident evidence pack |  |  | Yes | Yes |
| Multi-cluster federation |  |  | Yes | Yes |
| NIS2 and DORA notification drafts |  |  |  | Yes |
| Controls proven continuously, attested nodes, sealed audit record |  |  |  | Yes |
| High availability, active-active |  |  |  | Yes |
| Multi-tenancy for providers |  |  |  | Yes |
| Air-gapped deployment |  |  |  | Yes |
| FIPS 140-3 build on the AWS-LC FIPS module (certificate #5596 lists its release 4.0.0) |  |  |  | Yes |
| Four eyes: rule, response and configuration changes approved by a second person, freeze windows |  |  |  | Yes |
| Signed configuration, refused at start and reload unless its signature verifies |  |  |  | Yes |
| Signing and evidence keys held in your own key service (OpenBao or Vault Transit, or an HSM over PKCS#11), ML-DSA-65 signing keys included |  |  |  | Yes |

Prices are per node and published, and every paid tier is bought online:
[ebpfsentinel.io/pricing](https://ebpfsentinel.io/pricing). The row-by-row
matrix, with the licence feature behind each line, is at
[ebpfsentinel.io/compare](https://ebpfsentinel.io/compare), and each feature
has its page under
[Enterprise Features](https://docs.ebpfsentinel.io/features/enterprise/overview).

## License

GNU Affero General Public License v3.0 - see [LICENSE](LICENSE). The same crates are the base of the proprietary Enterprise edition, so contributions are accepted under the [Contributor Licence Agreement](CLA.md) - see [CONTRIBUTING.md](CONTRIBUTING.md#licence-of-your-contribution).

The agent attaches uprobes to system cryptographic libraries, reads package
databases and watches files through fanotify without linking any of them; how,
and what proves it, is in [LICENSING.md](LICENSING.md).
