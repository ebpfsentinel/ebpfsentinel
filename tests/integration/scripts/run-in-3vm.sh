#!/usr/bin/env bash
# run-in-3vm.sh - Run integration tests using the 3-VM transit topology
#
# Boots three Vagrant VMs (client/attacker + agent-router + backend),
# then runs BATS suites on the client VM. Traffic from the client is
# routed through the agent's eBPF datapath to reach the backend, so
# transit-only features (NAT, conntrack, QoS, L4/L2 LB, TLS DLP) can
# be exercised end-to-end.
#
# Subnets:
#   192.168.56.0/24 - client (.20) ↔ agent.eth1 (.10)
#   192.168.57.0/24 - agent.eth2 (.10) ↔ backend (.30)
#
# Usage:
#   ./run-in-3vm.sh                        # Run the transit suites
#   ./run-in-3vm.sh --suite 28             # Run a single suite by number
#   ./run-in-3vm.sh --suite perf/16        # A timed suite under tests/perf/ needing this lane
#   ./run-in-3vm.sh --transit-only         # Same as the default, kept explicit
#   ./run-in-3vm.sh --all                  # Every suite on disk, lane faults included
#   ./run-in-3vm.sh --profile nightly      # Only suites with suite_profiles==nightly
#   ./run-in-3vm.sh --suite 22 --filter "country"   # Only the matching tests of a suite
#   ./run-in-3vm.sh --skip-provision       # Skip vagrant up
#
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INTEGRATION_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
VAGRANT_DIR="${INTEGRATION_DIR}/vagrant"
SUITE_DIR="${INTEGRATION_DIR}/suites"
COVERAGE_MATRIX="${INTEGRATION_DIR}/coverage-matrix.yaml"

# A `soft_skip` on this lane means a prerequisite the lane is supposed to own
# went missing, so those skips fail by default rather than letting a
# provisioning gap read as a pass; EBPFSENTINEL_STRICT_SKIPS=0 downgrades them
# on a degraded box. `env_skip` is unaffected - see lib/skip_policy.bash.
export EBPFSENTINEL_STRICT_SKIPS="${EBPFSENTINEL_STRICT_SKIPS:-1}"

# ── Parse arguments ────────────────────────────────────────────────
SUITE=""
TRANSIT_ONLY=false
ALL_SUITES=false
SKIP_PROVISION=false
PROFILE=""
# Run only the tests whose name matches (bats --filter): a rerun after a fix
# replays the failed tests, not the whole suite.
FILTER=""

while [ $# -gt 0 ]; do
    case "$1" in
        --suite)          SUITE="$2"; shift 2 ;;
        --transit-only)   TRANSIT_ONLY=true; shift ;;
        --all)            ALL_SUITES=true; shift ;;
        --skip-provision) SKIP_PROVISION=true; shift ;;
        --profile)        PROFILE="$2"; shift 2 ;;
        --filter)         FILTER="$2"; shift 2 ;;
        *) echo "Unknown option: $1" >&2; exit 1 ;;
    esac
done

# ── Ensure VMs are running ─────────────────────────────────────────
if [ "$SKIP_PROVISION" != "true" ]; then
    echo "=== Booting 3-VM transit environment ==="
    cd "$VAGRANT_DIR"
    VAGRANT_3VM=1 vagrant up agent attacker backend
    cd "$INTEGRATION_DIR"
fi

# `vagrant up` neither re-applies hardware config nor re-runs provisioners on a
# VM that is already running. A lane brought up from a 2-VM session therefore
# keeps a single private NIC on the agent and no backend route on the client,
# and both faults are silent:
#
#   * missing agent eth2  -> every transit suite dies in setup_file with
#     "resolve ifindex for `eth2`";
#   * missing client route -> the client reaches the backend over the shared
#     NAT segment instead of through the agent, so the suites pass traffic that
#     never touches the datapath and then fail on assertions about it.
#
# The second is the dangerous one: it looks exactly like a product regression.
# Check both, and repair with the named `transit-routing` provisioner only - a
# full `--provision` would also re-run the eBPF build, which compiles every
# program into its own target dir and has filled the VM's disk before now.
echo "=== Checking the 3-VM transit wiring ==="
cd "$VAGRANT_DIR"

if ! VAGRANT_3VM=1 vagrant ssh agent -c "ip -o link show eth2" >/dev/null 2>&1; then
    echo "    agent lacks the 192.168.57.0/24 transit NIC, reloading"
    VAGRANT_3VM=1 vagrant reload agent
    VAGRANT_3VM=1 vagrant provision agent --provision-with transit-routing
    if ! VAGRANT_3VM=1 vagrant ssh agent -c "ip -o link show eth2" >/dev/null 2>&1; then
        echo "ERROR: agent still has no eth2 after reload - cannot run transit suites" >&2
        exit 1
    fi
fi

# The client must reach the backend subnet *via the agent*, not via eth0/NAT.
_client_routes_via_agent() {
    VAGRANT_3VM=1 vagrant ssh attacker \
        -c "ip route get 192.168.57.30 | head -1 | grep -q 'via 192.168.56.10'" >/dev/null 2>&1
}
if ! _client_routes_via_agent; then
    echo "    client routes to the backend subnet off-path, re-provisioning its route"
    VAGRANT_3VM=1 vagrant provision attacker --provision-with transit-routing
    if ! _client_routes_via_agent; then
        echo "ERROR: client still reaches 192.168.57.0/24 without traversing the agent." >&2
        echo "       Transit suites would assert on traffic the datapath never saw." >&2
        exit 1
    fi
fi

# And the backend must send replies back through the agent.
_backend_routes_via_agent() {
    VAGRANT_3VM=1 vagrant ssh backend \
        -c "ip route get 192.168.56.20 | head -1 | grep -q 'via 192.168.57.10'" >/dev/null 2>&1
}
if ! _backend_routes_via_agent; then
    echo "    backend routes to the client subnet off-path, re-provisioning its route"
    VAGRANT_3VM=1 vagrant provision backend --provision-with transit-routing
    if ! _backend_routes_via_agent; then
        echo "ERROR: backend still reaches 192.168.56.0/24 without traversing the agent." >&2
        exit 1
    fi
fi

echo "    OK"

# `vagrant up` synchronises the rsync folders on its way past, so a lane that
# boots the VMs always tests the working tree. A lane started with
# --skip-provision boots nothing and therefore synchronises nothing: it runs
# whatever was last copied onto the VMs, which is the worst kind of stale,
# because an edit made since then is simply invisible and the run reports on
# code nobody is looking at. Synchronise explicitly, every time.
echo "=== Synchronising the working tree onto the VMs ==="
if ! VAGRANT_3VM=1 vagrant rsync agent attacker backend; then
    echo "ERROR: could not synchronise the working tree - the lane would test a stale copy." >&2
    exit 1
fi
echo "    OK"

cd "$INTEGRATION_DIR"

# ── Build suite list ───────────────────────────────────────────────
list_transit_suites() {
    # Emit the suites that actually exercise the transit path.
    #
    # The list comes from the `lanes` field of the `attack_suites` section of
    # coverage-matrix.yaml, which is the one part of that file keyed by suite
    # rather than by feature. The `coverage` section above it cannot answer
    # this question: a row there is a feature and its `suites` list spans every
    # lane the feature is touched on, so reading it gave sixteen suites, of
    # which five failed for want of a network namespace that exists on no VM of
    # this lane and one passed for the wrong reason - asserting a connection was
    # refused when nothing had tried to open one. Neither can `topology`, which
    # is the fewest machines a suite needs rather than where it is meant to run.
    #
    # A suite kept out of every lane's list is a suite nothing runs, so the
    # three runners read the same field and the check below asserts that what
    # the suites say about themselves and what the matrix says agree.
    local named derived
    named="$(awk '
        /^attack_suites:/ { inblk=1; next }
        inblk && /^[a-z_]+:/ { inblk=0 }
        inblk && /^[[:space:]]*-?[[:space:]]*suite:/ {
            s=$NF; gsub(/[\042\047]/,"",s); last=s; next
        }
        inblk && /^[[:space:]]*lanes:/ {
            if (last!="" && last !~ /\// && index($0, "3vm") > 0) print last
            last=""
        }
    ' "${COVERAGE_MATRIX}" | sort -u)"

    # A transit suite names the third VM: it gates on skip_if_not_3vm, reaches
    # the backend, or asks for the route through the agent. A suite doing that
    # and missing from the matrix would silently never run here.
    derived="$(grep -lE 'skip_if_not_3vm|_backend_ssh|BACKEND_VM_IP|route_via_agent|start_backend_service' \
        "${SUITE_DIR}"/*.bats 2>/dev/null \
        | while IFS= read -r f; do basename "$f" | sed 's/-.*//'; done \
        | sort -u)"

    if [ "$named" != "$derived" ]; then
        echo "ERROR: coverage-matrix.yaml lanes and the suites disagree on the transit lane" >&2
        echo "  matrix: $(echo "$named" | tr '\n' ' ')" >&2
        echo "  suites: $(echo "$derived" | tr '\n' ' ')" >&2
        exit 1
    fi
    echo "$named"
}

# Emit suite numbers whose suite_profiles entry matches $PROFILE.
list_profile_suites() {
    python3 - "$PROFILE" <<PY
import sys, yaml
profile = sys.argv[1]
with open("${COVERAGE_MATRIX}") as f:
    doc = yaml.safe_load(f)
for num, prof in (doc.get("suite_profiles") or {}).items():
    if prof == profile:
        print(num)
PY
}

build_suite_args() {
    if [ -n "$PROFILE" ]; then
        local names paths
        names="$(list_profile_suites | sort)"
        if [ -z "$names" ]; then
            echo "ERROR: No suites with profile='${PROFILE}' in coverage-matrix.yaml" >&2
            exit 1
        fi
        paths=""
        while IFS= read -r n; do
            [ -z "$n" ] && continue
            local p
            p="$(ls "${SUITE_DIR}/${n}"-* 2>/dev/null | head -1)" || true
            [ -n "$p" ] && paths="${paths} ${p}"
        done <<< "$names"
        echo "$paths"
        return
    fi

    if [ -n "$SUITE" ]; then
        local match
        # perf/<n> names a timed suite under tests/perf/ that needs this lane.
        case "$SUITE" in
            perf/*) match="$(ls "${INTEGRATION_DIR}/../perf/${SUITE#perf/}"*.bats 2>/dev/null | head -1)" || true ;;
            *) match="$(ls "${SUITE_DIR}/${SUITE}"*.bats 2>/dev/null | head -1)" || true ;;
        esac
        if [ -z "$match" ]; then
            echo "ERROR: No suite matching '${SUITE}' in ${SUITE_DIR}" >&2
            exit 1
        fi
        echo "$match"
        return
    fi

    if [ "$TRANSIT_ONLY" = "true" ]; then
        local names paths
        names="$(list_transit_suites)"
        if [ -z "$names" ]; then
            echo "ERROR: No suite under ${SUITE_DIR} exercises the transit topology" >&2
            exit 1
        fi
        paths=""
        while IFS= read -r n; do
            [ -z "$n" ] && continue
            local p
            p="$(ls "${SUITE_DIR}/${n}"* 2>/dev/null | head -1)" || true
            [ -n "$p" ] && paths="${paths} ${p}"
        done <<< "$names"
        echo "$paths"
        return
    fi

    # Default: the transit suites, which is what this lane exists to run and
    # what its usage has always said it runs. Running every suite here was the
    # older behaviour and it was wrong: the local-lane suites need a network
    # namespace the client VM does not have, so they failed on a lane fault
    # that reads exactly like a product regression. `--all` is still there for
    # a deliberate sweep.
    if [ "$ALL_SUITES" = "true" ]; then
        ls "${SUITE_DIR}"/*.bats 2>/dev/null
        return
    fi
    local names paths
    names="$(list_transit_suites)"
    if [ -z "$names" ]; then
        echo "ERROR: No suite under ${SUITE_DIR} exercises the transit topology" >&2
        exit 1
    fi
    paths=""
    while IFS= read -r n; do
        [ -z "$n" ] && continue
        local p
        p="$(ls "${SUITE_DIR}/${n}"* 2>/dev/null | head -1)" || true
        [ -n "$p" ] && paths="${paths} ${p}"
    done <<< "$names"
    echo "$paths"
}

SUITES="$(build_suite_args)"
if [ -z "$SUITES" ]; then
    echo "ERROR: No test suites found" >&2
    exit 1
fi

REMOTE_SUITES=""
for s in $SUITES; do
    bn="$(basename "$s")"
    case "$s" in
        */perf/*) REMOTE_SUITES="${REMOTE_SUITES} ../perf/${bn}" ;;
        *) REMOTE_SUITES="${REMOTE_SUITES} suites/${bn}" ;;
    esac
done

# ── Heal attacker -> agent SSH trust ───────────────────────────────
# Every suite that drives the agent from here reaches it over ~/.ssh/agent_key,
# and a refused login is the quietest failure on the lane: the helpers read it
# as a topology the run was not given, so the whole suite skips and the lane
# reports green having tested nothing. The attacker re-copies the key on each
# boot, but a run with --skip-provision boots nothing, so check and repair the
# pair here as well. ssh-copy-id is idempotent.
cd "$VAGRANT_DIR"
VAGRANT_3VM=1 vagrant ssh attacker -c '
  if ! ssh -i ~/.ssh/agent_key -o StrictHostKeyChecking=no -o ConnectTimeout=5 -o ServerAliveInterval=5 -o ServerAliveCountMax=3 -o BatchMode=yes \
        -o BatchMode=yes vagrant@192.168.56.10 true 2>/dev/null; then
    [ -f ~/.ssh/agent_key ] || ssh-keygen -t ed25519 -f ~/.ssh/agent_key -N "" -q
    if command -v sshpass >/dev/null 2>&1; then
      sshpass -p vagrant ssh-copy-id -i ~/.ssh/agent_key.pub \
        -o StrictHostKeyChecking=no -o ConnectTimeout=5 -o ServerAliveInterval=5 -o ServerAliveCountMax=3 \
        vagrant@192.168.56.10 >/dev/null 2>&1 \
        && echo "agent SSH trust established" \
        || echo "WARN: could not establish agent SSH trust"
    fi
  fi
' || true
cd "$INTEGRATION_DIR"

# ── Heal attacker → backend SSH trust ──────────────────────────────
# Vagrant provisions VMs in definition order, so a combined `up` runs the
# attacker's backend-key copy before the backend VM exists - leaving the
# transit suites (50/51 capture + iperf3) unable to reach the backend.
# Re-copy the key here (idempotent) now that all three VMs are up.
cd "$VAGRANT_DIR"
VAGRANT_3VM=1 vagrant ssh attacker -c '
  if ! ssh -i ~/.ssh/backend_key -o StrictHostKeyChecking=no -o ConnectTimeout=5 -o ServerAliveInterval=5 -o ServerAliveCountMax=3 -o BatchMode=yes \
        -o BatchMode=yes vagrant@192.168.57.30 true 2>/dev/null; then
    if command -v sshpass >/dev/null 2>&1; then
      sshpass -p vagrant ssh-copy-id -i ~/.ssh/backend_key.pub \
        -o StrictHostKeyChecking=no -o ConnectTimeout=5 -o ServerAliveInterval=5 -o ServerAliveCountMax=3 \
        vagrant@192.168.57.30 2>/dev/null \
        && echo "backend SSH trust established" \
        || echo "WARN: could not establish backend SSH trust"
    fi
  fi
' || true
cd "$INTEGRATION_DIR"

# ── Run BATS suites on client VM ───────────────────────────────────
echo "=== Running tests on client VM (192.168.56.20) → agent (.10/.57.10) → backend (192.168.57.30) ==="
echo "  Suites: $(echo "$REMOTE_SUITES" | wc -w | tr -d ' ')"
echo ""

cd "$VAGRANT_DIR"
# The agent's management address, resolved from here because this host reaches
# it whatever the datapath has decided about the attacker. The suites drive the
# agent through it (see AGENT_CTL_IP in lib/vm_helpers.bash); an empty answer
# leaves them on the private address.
AGENT_CTL_IP="$(VAGRANT_3VM=1 vagrant ssh agent -c "ip -4 -o addr show eth0" 2>/dev/null |
    awk '{ sub(/\/.*/, "", $4); print $4; exit }' | tr -d '\r')" || AGENT_CTL_IP=""
echo "  Agent control address: ${AGENT_CTL_IP:-192.168.56.10 (eth0 not resolved)}"

# One lane at a time drives the agent. The suites start and stop the agent VM's
# only agent, so a second run sharing it kills the first one's agent between
# two tests and both report failures neither caused. A run whose host side dies
# (a timeout, a closed terminal) leaves its bats running on the attacker, and
# the next run would meet it exactly that way, so the lock is taken there, not
# here: it is held for as long as that bats lives, wherever it was started from.
# A suite's own tunables (a timed suite's sides, its window) cross to the
# attacker as they were set here, quoted so a value with a space stays one.
PASSTHROUGH=""
while IFS='=' read -r name _; do
    PASSTHROUGH+="export ${name}=$(printf '%q' "${!name}") && "
done < <(env | grep -E '^(BASELINE|LB_WRK|PERF)_[A-Z0-9_]*=' || true)

VAGRANT_3VM=1 vagrant ssh attacker -c \
    "cd /home/vagrant/ebpfsentinel/tests/integration && ${PASSTHROUGH}\
     export EBPF_3VM_MODE=true && \
     export EBPFSENTINEL_LANE_CLAIMS='transit-3vm' && \
     export EBPF_2VM_MODE=true && \
     export AGENT_VM_IP=192.168.56.10 && \
     export AGENT_CTL_IP=${AGENT_CTL_IP:-192.168.56.10} && \
     export AGENT_BACKEND_IP=192.168.57.10 && \
     export ATTACKER_VM_IP=192.168.56.20 && \
     export BACKEND_VM_IP=192.168.57.30 && \
     export AGENT_SSH_KEY=~/.ssh/agent_key && \
     export BACKEND_SSH_KEY=~/.ssh/backend_key && \
     export EBPFSENTINEL_STRICT_SKIPS=${EBPFSENTINEL_STRICT_SKIPS:-1} && \
     exec 9>/tmp/ebpfsentinel-lane.lock && \
     { flock -n 9 || { echo 'another lane run still drives the agent from this VM:' >&2; pgrep -af bats >&2; exit 1; }; } && \
     bats --timing ${FILTER:+--filter $(printf %q "$FILTER")} ${REMOTE_SUITES}"

echo ""
echo "=== 3-VM test run complete ==="
