# eBPFsentinel demo lab

Two labs you start alone on one Linux host, with nothing to sign up for. The
tutorials in the documentation run every command against them, and the videos
were recorded from them.

It is retrieved from the release and from nowhere else, like every other
artifact, and checked before it is unpacked. The archive is listed in the
release's `ebpfsentinel-SHA256SUMS`, signed keyless by the release workflow:

```bash
BASE=https://github.com/ebpfsentinel/ebpfsentinel-release/releases/latest/download
curl -fsSLO "$BASE/ebpfsentinel-demo.tar.gz"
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

tar xzf ebpfsentinel-demo.tar.gz && cd ebpfsentinel-demo
```

That tarball is this directory, with two differences: an `.env` pinning
`EBPFSENTINEL_TAG` to the release it came from, so the lab keeps running that
release rather than following `latest`, and no `compose.local.yaml`, since
`--local` builds from a checkout and a tarball is not one. The same check is
also `policy/verify.sh sums ebpfsentinel-SHA256SUMS ebpfsentinel-SHA256SUMS.sig
ebpfsentinel-SHA256SUMS.crt`; `verify.sh` is attached to the measurements
release `measurements/v<version>`, not to the product release.

| Lab | Start | What it shows |
|---|---|---|
| Compose | `sudo ./demo.sh up` | A SYN flood stopped and its source blocked, a card number caught inside TLS, a workload cut off for calling an AI provider |
| GitOps | `./gitops/gitops.sh up` | The same rule arriving on a fleet through a commit, and leaving it through a revert |

## What the host needs

- Linux 6.18 or later with BTF (`/sys/kernel/btf/vmlinux`). Ubuntu 26.04, Ubuntu 24.04
  with its HWE kernel, Debian 13 with the trixie-backports kernel and Fedora 43
  all qualify.
- Docker with the compose plugin.
- On Ubuntu 24.04 and later (`kernel.apparmor_restrict_unprivileged_userns=1`),
  the agent's AppArmor profile loaded, from this directory:
  `sudo apparmor_parser -r "$PWD/apparmor.d/ebpfsentinel-agent"`. It grants
  `userns` to `/usr/local/bin/ebpfsentinel-agent`, the path the agent image
  runs, and leaves the restriction in force for everything else. Only where
  `apparmor_parser` is unavailable, lift the restriction for the session
  instead: `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`.
  The script checks for either and says so rather than changing anything.
- For the GitOps lab, `git` and `curl`. kind, kubectl, helm and the Argo CD
  manifest are fetched into `gitops/.run/` at pinned versions and checked
  against their SHA-256; `down` deletes them.

## Compose lab

```bash
sudo ./demo.sh up
sudo ./demo.sh agent status
sudo ./demo.sh down
```

`up` pulls the published agent and warden images. From a checkout of the
repository, `up --local` builds both from it instead, through
`compose.local.yaml`, which changes nothing else
about the lab: same bridge, same addresses, same `agent.yaml`. Use it on a host
with no access to the published images, and when testing a patch, since the lab
then runs that patch rather than the last published build. The agent image
copies `../ebpf-out/`, which the pinned nightly fills through
`cargo xtask ebpf-build` from the repository root, and `--local` checks that
directory before building rather than failing inside Docker. The mode is
remembered in `.run/`, so `down` and `agent` act on the lab that `up` created.

It creates a bridge named `esdemo0` on `172.30.66.0/24` and attaches the
agent to it alone, so nothing the lab does touches the host's own uplink.

| Container | Address | Role |
|---|---|---|
| `warden`, `agent` | host network | the published images, rootless agent and its broker |
| `target` | `172.30.66.1` | the protected service, HTTP on 80 and HTTPS on 443 |
| `attacker` | `172.30.66.66` | sends the flood |
| `app` | `172.30.66.20` | a workload speaking TLS through OpenSSL |

The agent's configuration is `agent.yaml`, read as it stands by every
scenario.

## Recording a scenario

```bash
sudo ./capture.sh syn-flood
sudo ./demo.sh down && sudo ./demo.sh up
sudo ./capture.sh dlp-tls
```

`capture.sh` runs a scenario's commands against the compose lab, in the
tutorial's order, and writes `captures/<id>.json`. That file holds the agent's
version and commit, the kernel and the date, and for each command the argv,
what it printed and its exit status. The website draws its terminals from these
files and from nothing else, so a session on a page is one somebody ran.
`syn-flood`, `dlp-tls`, `shadow-ai` and `trace` need the lab, one fresh lab
each, because a scenario leaves its source blocked. `host-check` needs no lab.

The two refusals that need `bpf` in the host's `lsm=` cannot be shown by a
lab running in a container. The integration lane's agent VM records them
through `tests/integration/scripts/capture-refusals.sh`, which uses this
script's `begin` and `step` verbs. The site refuses a capture taken from an
agent older than the one the release manifest pins, so record again after a
release moves the pin.

## GitOps lab

```bash
./gitops/gitops.sh up
eval "$(./gitops/gitops.sh env)"
git clone git://localhost:9418/estate.git
./gitops/gitops.sh down
```

A one-node kind cluster running Argo CD (core install) and a git server. The
repository it serves holds the agent's Helm chart, vendored under `chart/`,
and its values in `agent.yaml`, seeded from `gitops/estate/`. Argo CD keeps
the `ebpfsentinel` namespace equal to the repository, polling it every
fifteen seconds with no jitter, and reads chart and values from one source so
both always come from the same commit; `gitops/changes/` holds the change the
tutorial commits.

`EBPFSENTINEL_TAG` picks the image tag in both labs, `latest` by default, and
the `.env` of a downloaded lab sets it to that release: compose reads that file
on its own, and `gitops.sh` reads the one key out of it so both labs run the
same release.
`AGENT_CHART`, an absolute path to a checkout's `charts/ebpfsentinel`, points
the GitOps lab at it instead of the published chart.
