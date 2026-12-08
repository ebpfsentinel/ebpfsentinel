# Contributing to eBPFsentinel

## Licence of your contribution

The agent is published under the AGPL-3.0, and the same crates are the base of
eBPFsentinel Enterprise, the proprietary product built on them as libraries. A
contribution merged here is therefore also shipped in Enterprise, under a
commercial licence rather than the AGPL.

That needs more than the AGPL, so every pull request accepts the
[Contributor Licence Agreement](CLA.md) through the box that names it in the
pull request template. You keep the copyright on what you write; you grant us a
licence to distribute it under the AGPL and under other terms, proprietary ones
included, and we commit that what we merge stays available under the AGPL in
this repository. The `cla` workflow refuses a pull request whose box is not
ticked; maintainers working for the publisher contribute under their contract
and are not asked.

## Prerequisites

| Requirement | Version | Purpose |
|-------------|---------|---------|
| Linux kernel | 6.18+ with BTF | eBPF program loading (BPF token delegation, signed programs, the kfuncs the programs call) |
| Rust stable | 1.99+ | Userspace crates |
| Rust nightly | the date in `crates/ebpf-programs/rust-toolchain.toml` | eBPF kernel programs (`bpfel-unknown-none`) |
| `bpftool` | any | eBPF program inspection |
| `iproute2` | any | Network interface management |
| `protoc` | 3.x+ | gRPC proto compilation |
| `jq` | any | Integration tests |
| [BATS](https://github.com/bats-core/bats-core) | 1.10+ | Integration tests |
| [grpcurl](https://github.com/fullstorydev/grpcurl) | any | gRPC integration tests |

### Install Rust Toolchains

```bash
# Stable (userspace)
rustup toolchain install stable
rustup component add rustfmt clippy rust-src

# Nightly (eBPF programs). The date is pinned in
# crates/ebpf-programs/rust-toolchain.toml and `cargo xtask ebpf-build` passes
# it to cargo itself, so rustup installs it on the first build and there is no
# version to type here. A bare `nightly` is not what builds the objects.
rustup toolchain install "$(sed -n 's/^channel[[:space:]]*=[[:space:]]*"\(.*\)"/\1/p' crates/ebpf-programs/rust-toolchain.toml)" --component rust-src
```

## Building

### Userspace Agent

```bash
cargo build                         # Debug build
cargo build --release               # Release build
```

### eBPF Kernel Programs

```bash
cargo xtask ebpf-build              # Builds all eBPF programs with the pinned nightly
```

The eBPF programs are built for `bpfel-unknown-none` (little-endian BPF), copied to `target/bpfel-unknown-none/release/` at the workspace root and signed there. The `xtask` crate orchestrates this.

### Full Build

```bash
cargo xtask ebpf-build && cargo build --release
```

## Testing

### Unit Tests

```bash
cargo test                          # All crates (requires protoc)
cargo test -p ebpfsentinel-domain  # Domain crate only (no protoc needed)
cargo test -p infrastructure        # Config + infra tests
cargo test -p adapters              # Adapter tests (requires protoc)
```

The domain crate does no I/O and depends on no framework and on no other workspace crate except `ebpf-common`; what it pulls in are parsing, matching and hashing libraries (`regex`, `pcre2`, `aho-corasick`, `sha2`, `x509-parser` and the like, listed in `crates/domain/Cargo.toml`). It contains the bulk of the tests and is the fastest feedback loop during development.

### Integration Tests

One BATS file per suite under `tests/integration/suites/`, each testing the agent as a running binary; `ls tests/integration/suites/*.bats | wc -l` counts them. Which suites a CI profile runs (`pr`, `datapath`, `nightly`, `manual`) is read from the `suite_profiles` block of `tests/integration/coverage-matrix.yaml`, where every suite must have an entry:

```bash
tests/integration/scripts/list-suites-by-profile.sh --list pr      # suite ids of one profile
tests/integration/scripts/list-suites-by-profile.sh --lane <id>    # the lane a suite runs on (local, 2vm, 3vm, runtimes)
```

`tests/integration/README.md` describes the lanes, the fixtures and the Vagrant topologies.

```bash
cd tests/integration

# Run all suites
make test

# Run a single suite
make test-suite SUITE=01-agent-lifecycle

# Run in a Vagrant VM (full isolation)
make vagrant-up && make test-vm

# Kubernetes suite (requires minikube)
make test-suite SUITE=10-kubernetes
```

### Benchmarks

Criterion benchmarks for the domain engines, one `[[bench]]` target each in `crates/domain/Cargo.toml`:

```bash
cargo bench -p ebpfsentinel-domain               # Run all benchmarks
cargo bench -p ebpfsentinel-domain -- firewall   # Filter by name
```

Benchmark results generate HTML reports in `target/criterion/`. `benchmarks.yml` runs weekly and on demand, comparing head against the main commit of a week earlier.

## Code Style

### Formatting

```bash
cargo fmt --check                   # Verify
cargo fmt                           # Fix
```

Rust formatting with the repository's `rustfmt.toml` (edition 2024, field-init and try shorthands), the same file every workspace of the project carries.

### Linting

Zero-warning policy with pedantic clippy:

```bash
cargo clippy -- -D warnings         # Must pass with zero warnings
```

Lint configuration is in `Cargo.toml` under `[workspace.lints.clippy]`:
- `all = deny` (baseline)
- `pedantic = warn` (stricter checks)
- A few targeted allows (`module_name_repetitions`, `must_use_candidate`, etc.)

### Dependency Audit

```bash
cargo deny check -W unmaintained    # License, advisory, ban, source checks
```

The `deny.toml` policy:
- Approved dependency licences are the `allow` list of its `[licenses]` section (permissive licences plus `AGPL-3.0-only`); OpenSSL is not on it
- Unknown registries and git sources denied
- Vulnerability advisories denied, none ignored; unmaintained crates printed as warnings
- `LICENSING.md` says what the agent links, attaches to and reads, and why each licence is compatible

## Architecture

### Hexagonal / DDD

```
domain ← ports ← application
                ← infrastructure
                ← adapters ← agent (binary)
```

**Rules:**
- `domain` depends on no other layer and does no I/O - pure business logic, `#![forbid(unsafe_code)]`; its one workspace dependency is `ebpf-common`, the types shared with the kernel programs
- `ports` defines traits consumed by adapters (primary) and implemented by adapters (secondary)
- `application` orchestrates domain engines via port traits
- `adapters` implements port traits (HTTP, gRPC, eBPF, redb storage)
- `agent` wires everything together at startup

### Domain Engines

Each security domain follows the same structure:

```
crates/domain/src/<domain>/
├── entity.rs     # Types, enums, constants
├── engine.rs     # Core logic (stateless evaluation)
├── error.rs      # Domain-specific errors (thiserror)
└── mod.rs        # Re-exports
```

Engines are pure functions that take input + rules and return decisions. No I/O, no async, no side effects.

### eBPF Programs

Each eBPF program is a separate crate under `crates/ebpf-programs/`:

```
crates/ebpf-programs/<program>/
├── Cargo.toml    # Dependencies: aya-ebpf, ebpf-common, network-types
└── src/
    └── main.rs   # #![no_std] #![no_main] entry point
```

Programs share types via `ebpf-common` (`#[repr(C)]` structs).

### The eBPF Loader Diverges from Upstream aya

The agent does **not** load eBPF with aya. Everything goes through
`crates/adapters/src/ebpf/kfunc_loader.rs::load_object_token`, which creates the
maps and loads the programs with raw `bpf(2)` syscalls. aya is used only as the
typed-map wrapper: the raw map fds are wrapped back into `aya::maps::Map`
variants so every map manager and event reader consumes them unchanged. Expect
to work inside this divergence rather than around it; it is permanent, not a
migration in progress.

Two kernel features force it, and aya 0.16.0 supports neither in full:

- **BPF token delegation.** The agent runs with no `CAP_BPF`. Every
  `BPF_MAP_CREATE` and `BPF_PROG_LOAD` must carry `BPF_F_TOKEN_FD` plus a token
  fd. aya has no field for either, so no aya call can load anything here.
- **kfunc relocation.** A kfunc call is a `BPF_PSEUDO_KFUNC_CALL` instruction
  whose `imm` holds a kernel BTF id and whose `off` indexes a program-load
  `fd_array` of module BTF fds. `aya-obj` resolves typed ksyms against vmlinux
  (`resolve_externs`, `relocate_externs`) but always writes `off = 0`: it reads
  no module BTF, keeps no split BTF and builds no `fd_array`, so the conntrack
  kfuncs from `nf_conntrack` cannot be reached through it. Nor can the vmlinux
  ones we call, the dynptr and XDP receive-metadata families: upstream resolves
  only externs a `.ksyms` BTF section declares, `bpf-linker` emits no such
  section for an `extern "C"` item, and `relocate_externs` stops on the first
  call site with `ExternNotFound`. `crates/adapters/tests/kfunc_upstream_resolution.rs`
  asserts that against the built objects and fails the day upstream agrees with
  `kfunc.rs`, which is the day the vmlinux half can be handed back; the module
  half and the token stay ours either way.

#### Upstream surface we depend on

Only the pieces below are load-bearing. A bump breaks the loader only if one of
them moves.

| Item | Crate | Used for |
|---|---|---|
| `Object::parse`, `fixup_and_sanitize_btf`, `ProgramSection` | `aya-obj` | Parsing the prepatched ELF and walking its programs |
| `btf::Btf::to_bytes`, `btf::BtfFeature` | `aya-obj` | Building the BTF blob loaded before map creation |
| `aya_obj::Map` (`Map::Btf` in particular) | `aya-obj` | Reading map definitions for `raw_map_create` |
| `aya_obj::generated::{bpf_insn, bpf_map_type}` | `aya-obj` | Instruction rewriting and map-type dispatch |
| `aya::maps::{Map, MapData}` | `aya` | Wrapping raw fds back into typed maps |
| `aya::sys::{is_devmap_prog_id_supported, is_cpumap_prog_id_supported}` | `aya` | The probes the typed `DevMap` and `CpuMap` wrappers size their values by, so our raw create agrees with what the wrapper expects |
| `aya::programs::{loaded_links, links::LinkType}` | `aya` | Best-effort attach introspection when `CAP_SYS_ADMIN` happens to be present |

`fixup_and_sanitize_btf` is the sharpest edge. It used to take a positional
`BtfFeatures` of eight booleans; since `aya-obj` 0.6.0 it takes a closure that
returns a predicate over the `BtfFeature` enum, asked at most once per feature
the object actually needs. The loader answers every feature as supported,
because the kernel floor carries all eight. A feature added to the enum lands
as nothing at all, since the predicate matches no variant by name: read the
enum on every bump and decide whether the floor still carries it. A feature
whose *meaning* changes lands as a verifier rejection at runtime.

The two prog-id probes run afresh on each call and answer an error as
unsupported, the same way the wrappers' own cached probe does. Under token
loading the probe cannot create its test map without `CAP_BPF`, so both sides
read the legacy 4-byte layout and still agree.

#### Costing the next aya bump

1. Re-read `aya::maps::Map::from` (`maps/mod.rs`) for map types newly promoted
   out of `Self::Unsupported`. `BPF_MAP_TYPE_USER_RINGBUF` is still unsupported
   as of 0.16.0, which is why no config-push path exists.
2. Re-read the `BtfFeature` enum and the `fixup_and_sanitize_btf` signature.
3. Diff `aya::sys::bpf::bpf_create_map` against our `map_create_attr`: our raw
   create is a deliberate re-derivation of it and must stay behaviourally
   identical, or a map the kernel creates one way gets bound another. Between
   0.14.0 and 0.16.0 it changed in spelling only.
4. Grep for `aya 0.16.0` in `crates/adapters/src/ebpf/` - each occurrence is a
   claim about upstream that must be re-verified, not just renumbered.
5. Run the loader unit tests plus at least one VM lane; the map-create layout
   tests catch mismatches that compile fine.

`aya` and `aya-obj` move together, always: `aya` depends on one `aya-obj`
minor line, and two copies in the tree mean the `aya_obj::Map` we parse is not the
type `aya::maps::MapData` wraps. `cargo tree -d -p aya-obj` must print nothing.

On the kernel side, every program and `crates/ebpf-helpers` take `aya-ebpf`
0.3.0 and reach kernel types and raw helpers through it, as `aya_ebpf::bindings`
and `aya_ebpf::helpers::generated`, never by declaring `aya-ebpf-bindings`
themselves: a direct declaration is a second copy of every kernel struct the day
its version and the one `aya-ebpf` pins drift apart. `aya-ebpf` and its bindings,
macros and cty move as one, and a move is diffed object by object against the
previous build. `cargo tree -d` in a program crate must print no aya crate twice.
The raw `__sk_buff` behind a classifier or `cgroup_skb` context is private in
`SkBuff`, so a program reads it through `ebpf_helpers::raw_skb`. `aya-log`, `aya-log-common` and
`aya-log-parser` are not used and are refused: no program logs through aya, and
an event leaves the kernel through a ring buffer the agent decodes. `cargo deny`
reports duplicate versions as a warning, not an error, so a second copy of an
aya crate never fails the gate on its own: the `cargo tree -d` above is the
check.

#### Kernel-side surface added in aya-ebpf 0.3, decided one by one

A helper nobody calls is a dependency, not a capability, so each addition in
`aya-ebpf` 0.3.0 carries a decision, the no as explicitly as the yes. A yes
means a caller and a test; a no is reopened only by a program that needs it.

| Addition | Decision | Why |
|---|---|---|
| `TcContext::set_tc_classid` | no | `tc-qos` paces by earliest departure time through `bpf_skb_set_tstamp`; no classful qdisc reads a classid |
| `change_head` / `change_tail` on `TcContext` and `SkBuffContext` | no | no program grows or shrinks a packet; `tc-scrub` and the NAT programs rewrite in place |
| `SkBuffContext::data`, `data_end`, `family` | no | the cgroup skb programs read through `load`, the TC ones through `TcContext::data` already |
| Static ring-buffer alignment check | yes, inherited | always on and needs no caller; every event type is aligned to 8 bytes or less |
| Safe `CgrpStorage`, `InodeStorage`, `SkStorage` accessors | no | no program declares a local-storage map |
| `SockHash` / `SockMap` taking `&mut K` or `&ctx` | no | no sockmap and no `sk_msg` or `sk_skb` program |
| `btf_maps::Pinned<M>` and `#[btf_map(pin_by_name)]` | no | the loader owns pinning and sharing (`is_shareable_map`, `MapStore`); a pin flag in the ELF would be a second source of truth |
| `PerfEventArray::read_value` and `PerfEventValue` | no | no perf event array; events leave the kernel through ring buffers |
| `const fn` context accessors | yes, inherited | nothing to call and nothing to change |

Nothing in 0.3.0 resolves kfuncs, so `crates/ebpf-helpers/src/kfuncs.rs` keeps
declaring them by hand.

Adopting upstream `EbpfLoader` only becomes possible once aya can pass a token
fd on map-create and prog-load **and** relocate module kfunc calls. Until then,
treat `kfunc_loader.rs`, `kfunc_attach.rs`, `bpf_token.rs` and `map_store.rs` as
one unit: they are the load path.

### Adding a New Security Domain

1. Create engine in `crates/domain/src/<name>/` (entity, engine, error, mod)
2. Add the traits the service needs from outside in `crates/ports/src/secondary/` (application services are consumed as concrete types, so `primary/` stays empty)
3. Create app service in `crates/application/src/<name>_service_impl.rs`
4. Add HTTP handlers in `crates/agent/src/http/<name>_handler.rs`
5. Wire routes in `crates/agent/src/http/router.rs`, then regenerate `openapi.json` with `cargo xtask emit-openapi`
6. Add the config block in `crates/infrastructure/src/config/<name>.rs` and its field on `AgentConfig` in `config/mod.rs`; name the section in `config/ebpfsentinel.yaml` and set its keys in a file under `config/examples/` (`crates/infrastructure/tests/config_examples_parse.rs` fails otherwise)
7. Initialize in `crates/agent/src/startup.rs`
8. Add tests at each layer

## CI Pipeline

A pull request is answered by the workflows marked PR below, in under twenty
minutes; everything that boots a guest, starts the real agent or runs for an
hour is on a schedule, and a scheduled lane that fails opens or updates its own
issue (label `ci-lane`) and closes it when it passes again.

| Workflow | Trigger | Jobs |
|----------|---------|------|
| `ci.yml` | PR, push to main | Coverage matrix audit and surface gates, format, clippy (which also compiles the benchmarks), tests, MSRV check, tests on aarch64, OpenAPI drift, cargo-deny, coverage floors, Helm lint, release build, package lifecycle, NixOS module evaluation |
| `docker.yml` | PR and push touching the crates or a Dockerfile | Image builds (the image is the artefact) |
| `ebpf.yml` | PR, push to main | Build the kernel programs and run them against the verifier and crafted packets in the runner's kernel |
| `integration.yml` | Nightly, manual (`profile`: pr, datapath, nightly, full) | Build agent and eBPF objects; API suites, Docker suite and the datapath suites (12 shards) in a guest booting the floor kernel (`tests/integration/scripts/run-in-floor-vm.sh`); the multi-host suites, the soak and the transit run on a self-hosted Vagrant runner, skipped with a notice until the repository variable `VAGRANT_RUNNER` is `true` |
| `security.yml` | Daily, manual | Emerging Threats Open against Suricata, audit, deny, unsafe code audit, Miri, careful tests, fuzzing, SBOM generation |
| `kernel-matrix.yml` | Weekly, manual; the list check on PRs touching the kernel list | One job per listed kernel on the Vagrant runner (skipped with a notice without one) |
| `benchmarks.yml` | Weekly, manual (`base`) | One job per domain benchmark target, head against the main commit of a week ago |
| `mutation.yml` | Weekly, manual | cargo-mutants on the critical engines, 6 shards, one score |
| `cla.yml` | PR | The author ticked the box accepting `CLA.md` (members of the organisation and bots are not asked) |

The PR workflows must pass before merging.

## Pull Request Process

1. Create a feature branch from `main`
2. Make your changes following the patterns above
3. Ensure all checks pass locally:
   ```bash
   cargo fmt --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test
   cargo deny check -W unmaintained
   ```
4. Write or update tests for your changes
5. Open a PR targeting `main` and tick the box accepting [CLA.md](CLA.md)
6. CI must pass (format, lint, test, audit, CLA)

## Error Handling

- `thiserror` for library/domain errors (typed, matchable)
- `anyhow` for application-level errors (agent binary)
- Zero `.unwrap()` in production code
- `Result<T, DomainError>` for all domain engine methods

## Security

- Never commit credentials, keys, or secrets
- Config files containing secrets should be `chmod 640` or stricter
- All regex patterns are compiled with size and nesting limits (DoS prevention)
- Rule count limits are enforced at config load time
- See the [Security section in README.md](README.md#security) for the full security posture
