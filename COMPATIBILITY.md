# Compatibility

Where the eBPFsentinel agent runs: the kernel it needs, the distributions and managed Kubernetes node images that ship it, what the BPF LSM adds, how the agent is installed and which container runtimes it names. The README keeps a summary and points here; this file is the one to extend.

The same distribution and node image verdicts are on the docs' [prerequisites](https://docs.ebpfsentinel.io/getting-started/prerequisites) and [compatibility](https://docs.ebpfsentinel.io/operations/compatibility) pages. A row changes when a release ships, in all three places.

## Kernel

Linux only, kernel **6.18 or later with BTF** (`/sys/kernel/btf/vmlinux`), on x86_64 and aarch64 (the userspace tests run on both in CI). What matters is the running kernel, not the release.

## Distributions

| Distribution | Kernel it ships | Supported |
|---|---|---|
| Ubuntu 26.04 LTS | 7.0 | Yes |
| Ubuntu 24.04 LTS | 6.8 (GA), 7.0 (HWE since 24.04.5) | With the HWE kernel (`linux-generic-hwe-24.04`) |
| Ubuntu 22.04 | 5.15, HWE stops at 6.8 | No |
| Debian 13 | 6.12, 6.18 and later in trixie-backports | With the backports kernel |
| Debian 12 | 6.1 | No |
| Fedora 43+ | 6.19 and later | Yes |
| openSUSE Tumbleweed | rolling | Yes |
| SLES 16 / openSUSE Leap 16 | 6.12 | No |
| RHEL / Rocky / AlmaLinux 10 and 9 | 6.12 / 5.14 for the release's life | No |
| Alpine 3.23+ | 6.18 (`linux-lts`) | Yes |
| Alpine 3.22 and earlier | 6.12 or older | No |
| Arch Linux | rolling | Yes |
| NixOS 26.05+ | 6.18 | Yes (25.11 with `linuxPackages_6_18`) |
| Talos 1.12+ | 6.18 | Yes |
| Flatcar | 6.18 in the releases of 2026 | On a release that runs 6.18 (`uname -r`) |

## Managed Kubernetes

The node kernel is the provider's choice:

| Service | Node image | Kernel | Supported |
|---|---|---|---|
| EKS | Amazon Linux 2023 on kernel 6.18 (the AL2023 default since 2026-08-17) | 6.18 | Yes |
| EKS | Amazon Linux 2023 on kernel 6.1 or 6.12 | 6.1 / 6.12 | No |
| EKS | Bottlerocket `k8s-1.36` and later, outside FIPS | 6.18 | Yes |
| EKS | Bottlerocket FIPS variants | 6.12 | No |
| GKE | Container-Optimized OS 133 and later | 6.18 | Yes |
| GKE | Container-Optimized OS 125 to 129 | 6.12 | No |
| AKS | Ubuntu 26.04 node image (Kubernetes 1.36 and later) | 7.0 | Yes |
| AKS | Ubuntu 24.04 node image, Azure Linux 3.0 | 6.8, 6.6 | No |
| Scaleway Kapsule | Ubuntu node image | not published | Check `uname -r` on a node |

## BPF LSM

These also need the BPF LSM, `bpf` in the LSMs the kernel starts with; where `bpf` is absent each runs the fallback written beside it in [`capabilities.json`](capabilities.json):

| Capability | What it adds |
|---|---|
| `bpf_lsm` | programs at the security module hooks, where the kernel decides a call before it happens |
| `file_kfuncs` | a task's executable, a rendered path and a file's extended attribute read in the kernel |
| `copy_from_user_str` | the real argument vector of a process, read at exec |
| `network_executables` | the list of executables allowed to reach the network, decided before the socket exists |
| `executable_digest` | each executable's SHA-256 taken from IMA's hash at the exec |
| `write_refusal` | a write-open refused past a count, before a byte is written |
| `host_refuse` | a host rule refusing an exec, a connect, a bind, a chroot or an AF_ALG bind before the act |
| `host_refuse_host_hooks` | a host rule hearing or refusing a gain of root, a kernel module load, a ptrace attach or a mount before the act; nothing hears those acts without it |
| `self_protection` | the agent's own maps and links refused to every other task |
| `tamper_protection` | a signal, a trace or an unpin aimed at the agent refused unless a signed stop opened the window |

The refusal of an unsigned BPF load by the warden's load guard is an LSM program too. A test fails when a catalogue entry needing the LSM is missing from this table.

Without `lsm=` on its command line a kernel starts the list it was built with, read for each image above in [`tests/integration/records/2026-11-23-bpf-lsm-by-distribution.md`](tests/integration/records/2026-11-23-bpf-lsm-by-distribution.md) by `tests/integration/scripts/lsm-defaults.py`:

| `bpf` at boot | Distributions and node images |
|---|---|
| Yes | Ubuntu 26.04 and 24.04 HWE (AKS included), Debian 13 backports, Fedora, openSUSE Tumbleweed, Arch Linux, NixOS 26.05, Talos, Amazon Linux 2023 and Bottlerocket on 6.18 (EKS) |
| No, add `bpf` to `lsm=` | Alpine `linux-lts`, Flatcar |
| Not measured | Container-Optimized OS (GKE): read `/sys/kernel/security/lsm` on a node |

A command line that sets `lsm=` overrides the list; `ebpfsentinel-agent ebpf host-check` answers for a running host.

## Deployment

| Runs as | How |
|---|---|
| Native package | `.deb` / `.rpm`, systemd units for the agent and the warden |
| Signed tarball | any Linux host, same systemd units |
| Docker Compose | rootless agent and the warden broker holding a named capability set (neither `--privileged`), `network_mode: host` |
| Kubernetes | DaemonSet from the Helm chart, warden as a native sidecar |
| NixOS | the module in `dist/nix` |

The agent, warden and operator images are published for `linux/amd64` and `linux/arm64`, one multi-arch manifest per tag.

## Container runtimes

Every container gets its id and runtime from its cgroup path; the name, image and labels come from the enricher of its runtime.

| Container runtime on the host | Name, image, labels |
|---|---|
| Docker | Docker enricher |
| Podman, rootful and rootless | Podman enricher (socket), or the container store when no socket answers |
| containerd, CRI-O under Kubernetes | Kubernetes enricher (pod, namespace, labels) |
| containerd, CRI-O outside Kubernetes | id and runtime only |
| LXC, Incus, LXD, Proxmox CT | LXC enricher |
