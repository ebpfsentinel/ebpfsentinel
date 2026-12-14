#!/usr/bin/env bash
# Remove eBPFsentinel from this host and say what is left.
#
# It handles both install forms, because a host can carry either: the
# tarball's install.sh writes under /usr/local, a .deb or an .rpm writes
# under /usr. Files owned by a package manager are never deleted here - the
# script says which package to remove instead, because deleting a packaged
# file behind dpkg's or rpm's back leaves the database claiming it is there.
#
#   sudo dist/uninstall.sh            # stop, detach, remove the manual install
#   sudo dist/uninstall.sh --purge    # the same, and delete the configuration
#                                     # and the stored state
set -euo pipefail

PURGE=no
while [[ $# -gt 0 ]]; do
  case "$1" in
    --purge) PURGE=yes; shift ;;
    -h|--help) sed -n '2,18p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [[ $EUID -ne 0 ]]; then
  echo "Error: this script must be run as root." >&2
  exit 1
fi

ETC=/etc/ebpfsentinel
STATE=/var/lib/ebpfsentinel
LEFT=()

# Stopping the units does not take eBPFsentinel out of the datapath: the agent
# leaves its XDP, TC and cgroup links pinned under
# /sys/fs/bpf/ebpfsentinel-links so enforcement survives a restart. After the
# stop, `ebpfsentinel-agent uninstall` removes them, while the binary is still
# there; the sweep further down catches a host where it could not run.
# The agent unit refuses `systemctl stop`; its own stop command is the way
# down, recorded under "uninstall" and leaving the unit inactive (status 79), the
# warden following through its binding. Should the command not be answered (an
# API reconfigured beyond the key the agent drew for itself), a runtime drop-in
# lifts the refusal for this one stop, which the agent raises as an edit to its
# unit if it is still running to see it.
stop_agent() {
  systemctl is-active --quiet ebpfsentinel.service || return 0
  if ! /usr/local/bin/ebpfsentinel-agent stop --reason "$1" >/dev/null 2>&1; then
    mkdir -p /run/systemd/system/ebpfsentinel.service.d /run/systemd/system/ebpfsentinel-warden.service.d
    printf '[Unit]\nRefuseManualStop=no\n' > /run/systemd/system/ebpfsentinel.service.d/zz-allow-stop.conf
    printf '[Unit]\nRefuseManualStop=no\n' > /run/systemd/system/ebpfsentinel-warden.service.d/zz-allow-stop.conf
    systemctl daemon-reload || true
    systemctl stop ebpfsentinel.service ebpfsentinel-warden.service || true
    rm -f /run/systemd/system/ebpfsentinel.service.d/zz-allow-stop.conf /run/systemd/system/ebpfsentinel-warden.service.d/zz-allow-stop.conf
    systemctl daemon-reload || true
    return 0
  fi
  for _ in $(seq 1 60); do
    systemctl is-active --quiet ebpfsentinel.service || return 0
    sleep 0.5
  done
}

if command -v systemctl >/dev/null 2>&1; then
  echo "Stopping the units..."
  stop_agent "uninstall"
  systemctl disable ebpfsentinel.service ebpfsentinel-warden.service 2>/dev/null || true
fi

# Without the warden's socket and as root, the agent unlinks from the node's
# bpffs itself: links, held programs, maps.
for agent in /usr/local/bin/ebpfsentinel-agent /usr/bin/ebpfsentinel-agent; do
  [[ -x "${agent}" ]] || continue
  echo "Removing the agent's links and pins..."
  env -u EBPFSENTINEL_WARDEN_SOCK "${agent}" uninstall || true
  break
done

packaged=no
if command -v dpkg-query >/dev/null 2>&1 && dpkg-query -W -f='${Status}' ebpfsentinel 2>/dev/null | grep -q 'install ok installed'; then
  packaged=deb
elif command -v rpm >/dev/null 2>&1 && rpm -q ebpfsentinel >/dev/null 2>&1; then
  packaged=rpm
fi

if [[ "${packaged}" != no ]]; then
  echo ""
  echo "This host has eBPFsentinel installed as a package; its files belong to the package manager."
  case "${packaged}" in
    deb) echo "  Remove it with:  apt-get remove ebpfsentinel      (keeps ${ETC} and ${STATE})" ;;
    rpm) echo "  Remove it with:  dnf remove ebpfsentinel          (keeps ${ETC} and ${STATE})" ;;
  esac
  case "${packaged}" in
    deb) echo "  Or, to drop the configuration and the state too:  apt-get purge ebpfsentinel" ;;
    rpm) echo "  rpm has no purge; after the removal:  rm -rf ${ETC} ${STATE}" ;;
  esac
else
  echo "Removing the manually installed files..."
  rm -f /usr/local/bin/ebpfsentinel-agent /usr/local/bin/warden
  rm -rf /usr/local/lib/ebpfsentinel
  # The host profiles and this script. bash holds the script open, so
  # removing it from under the running copy is safe.
  rm -rf /usr/local/share/ebpfsentinel
  rm -f /etc/systemd/system/ebpfsentinel.service /etc/systemd/system/ebpfsentinel-warden.service
  rm -f /etc/apparmor.d/ebpfsentinel-agent
  rm -f /etc/sysctl.d/60-ebpfsentinel-userns.conf
  # The agent's user stays, as every distribution leaves a system user behind:
  # a file it still owns would otherwise pass to the next account given its id.
  rm -f /usr/lib/sysusers.d/ebpfsentinel.conf
  command -v systemctl >/dev/null 2>&1 && systemctl daemon-reload || true
fi

# Pins outlive a killed agent. They are removed in both cases, because a
# pinned program with nothing managing it is still attached.
# The agent's own list (`PIN_DIRS` in crates/agent/src/uninstall.rs), held to
# this line by a test.
PIN_DIRS="/sys/fs/bpf/ebpfsentinel-links /sys/fs/bpf/ebpfsentinel-held /sys/fs/bpf/ebpfsentinel /sys/fs/bpf/ebpfsentinel-dlp"
for pin in ${PIN_DIRS}; do
  [[ -e "${pin}" ]] || continue
  echo "Removing ${pin}..."
  if mountpoint -q "${pin}" 2>/dev/null; then
    umount "${pin}" || true
  fi
  rm -rf "${pin}" 2>/dev/null || true
done

# On a packaged host the configuration is the package's conffile and the
# purge is the package manager's to perform: deleting it here would leave
# dpkg or rpm recording a file that is not there, and the next upgrade would
# put the reference back over a host the operator believed purged.
if [[ "${PURGE}" == yes && "${packaged}" != no ]]; then
  echo ""
  echo "Nothing deleted: on a packaged host the purge belongs to the package manager (see above)."
  [[ -e "${ETC}" ]] && LEFT+=("${ETC} (the configuration, owned by the package)")
  [[ -e "${STATE}" ]] && LEFT+=("${STATE} (alerts, flows, captures and the API key)")
elif [[ "${PURGE}" == yes ]]; then
  echo "Removing the configuration and the stored state..."
  rm -rf "${STATE}"
  rm -rf "${ETC}"
else
  [[ -e "${ETC}" ]] && LEFT+=("${ETC} (the configuration)")
  [[ -e "${STATE}" ]] && LEFT+=("${STATE} (alerts, flows, captures and the API key)")
fi

# A kernel log of what the agent did is not ours to delete, and neither are
# the rules an administrator wrote into another subsystem. Say so rather than
# leaving somebody to discover it.
[[ -e /var/log/journal ]] && LEFT+=("the journal (journalctl --vacuum-time=1d clears it)")

echo ""
if [[ ${#LEFT[@]} -eq 0 ]]; then
  echo "Nothing of eBPFsentinel is left on this host."
else
  echo "Left in place on purpose:"
  for item in "${LEFT[@]}"; do
    echo "  - ${item}"
  done
  echo ""
  if [[ "${packaged}" == no ]]; then
    echo "Run this script with --purge to remove the configuration and the state as well."
  fi
fi
