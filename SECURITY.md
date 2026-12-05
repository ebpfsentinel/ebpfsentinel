# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| The latest release | Yes |
| Any earlier release | No: upgrade to the latest release |

Fixes ship in a new release; earlier releases are not patched.

## Reporting a Vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

If you discover a security vulnerability in eBPFsentinel, please report it responsibly via one of these channels:

**GitHub Security Advisories** (preferred): [Report a vulnerability](https://github.com/ebpfsentinel/ebpfsentinel/security/advisories/new)

### What to Include

- Description of the vulnerability
- Steps to reproduce
- Affected version(s)
- Impact assessment (if possible)
- Suggested fix (if any)

### Response Timeline

| Stage | Target |
|-------|--------|
| Acknowledgment | 48 hours |
| Initial assessment | 5 business days |
| Fix development | 14 days (critical), 30 days (high), 90 days (medium/low) |
| Public disclosure | After fix is released |

We will coordinate disclosure with the reporter. Credit is given to reporters unless they request anonymity.

## Security Measures

### Code Safety

- `#![forbid(unsafe_code)]` on the domain, ports, application, infrastructure, agent, TPM, `warden-proto` and `cli-parity` crates, and on the agent binary itself
- `#![deny(unsafe_code)]` on adapters: `unsafe` is allowed file by file (`#![allow(unsafe_code)]` at the top of each file that needs it, with its reason beside it), for the raw `bpf(2)` loader, map and ring buffer access, capture sockets and the other syscalls the agent issues itself
- `warden-client` forbids `unsafe` unless built with its `fd-pass` feature, which receives file descriptors over the warden socket
- The `warden` broker allows `unsafe` crate-wide: it issues the raw mount, `bpf` and user namespace syscalls the agent cannot
- The kernel programs (`ebpf-programs`, `ebpf-helpers`) and the types they share with userspace (`ebpf-common`, under `#![deny(unsafe_op_in_unsafe_fn)]`) are `unsafe` by nature; the kernel verifier checks them at load
- `xtask`, the development tooling that never ships, allows it in the one file that runs `BPF_PROG_TEST_RUN`
- Every `unsafe` block carries a `// SAFETY:` comment saying why it holds: `clippy::undocumented_unsafe_blocks` is denied workspace-wide
- Zero `.unwrap()` policy in production code (`clippy::unwrap_used` denied)

### Input Validation

- Regex patterns: 10 MiB size limit, 200 nesting depth (DoS prevention)
- Config rule count limits: 4096 rules max per domain (OOM prevention)
- DNS label length and query depth limits
- All user input sanitized before logging (injection prevention)

### Dependency Management
- `cargo deny check` enforces license compliance and blocks known advisories; no advisory is ignored, and an unmaintained crate is printed as a warning (`-W unmaintained`) so it is replaced rather than forgotten
- `cargo audit` runs daily in CI (`security.yml`)
- SBOM generated in CycloneDX format on every release
- Yanked crates and unknown registries are denied

### Authentication & Transport

- TLS 1.3 via rustls (aws-lc backend) for REST and gRPC
- JWT (RS256) and OIDC (JWKS) authentication
- API keys with constant-time comparison
- RBAC with admin, operator, and viewer roles

### eBPF Safety

- All eBPF programs pass the kernel verifier (memory safety, bounded execution)
- No arbitrary kernel memory access
- The agent holds no capability: it runs as its own unprivileged user, in a user namespace it creates, and loads its own eBPF programs through a BPF token scoped to the program, map and attach types its datapath uses. It never holds `CAP_BPF` or `CAP_NET_ADMIN`.
- What the kernel will not delegate sits in a small broker beside it, the warden, which keeps a named set of capabilities (`CAP_SYS_ADMIN`, `CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_SYS_PTRACE`, `CAP_BPF`, `CAP_PERFMON`, `CAP_DAC_READ_SEARCH`, plus `CAP_DAC_OVERRIDE` and `CAP_NET_BIND_SERVICE` under systemd and Compose) and does nothing else: it parses no traffic, answers one uid on a Unix socket, refuses what the policy written from the configuration before it started does not name, and runs under a seccomp filter that kills `execve`, `mount`, module loading, `ptrace` and namespace creation
- No container runs with `privileged: true`; the Kubernetes pod still needs the `privileged` Pod Security level, for the host network namespace and the warden's capabilities
- The warden's full capability set is in `dist/ebpfsentinel-warden.service`, `docker-compose.yml` and `charts/ebpfsentinel/values.yaml`; what a compromised agent can still do is on the docs page "The Agent and the Warden: What a Compromise Buys"
- Ring buffer backpressure prevents kernel-side resource exhaustion

### CI/CD Security

| Workflow | Schedule | Checks |
|----------|----------|--------|
| `security.yml` | Daily, manual | `cargo audit`, `cargo deny`, unsafe code audit, Miri, careful tests, fuzzing, SBOM; a failing run opens the lane's issue |
| `ci.yml` | Every PR and push to main | Format, clippy (`-D warnings`), full test suite, `cargo deny` |

## File Permissions

The agent warns at startup if config or key files are world-readable. Recommended permissions:

```bash
chmod 640 /etc/ebpfsentinel/config.yaml
chmod 600 /etc/ebpfsentinel/server.key
chmod 600 /etc/ebpfsentinel/jwt.pub
```
