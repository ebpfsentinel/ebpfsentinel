#!/bin/sh
# Runs before the files go, on both package formats.
#
# dpkg calls this with `upgrade` when the files are about to be replaced; rpm
# calls it with 1. In both cases the units are left alone, because postinst
# restarts whatever was running once the new files are in place, and the new
# agent adopts the links the old one left pinned. A real removal (`remove` on
# dpkg, 0 on rpm) stops them, then takes the links off: the agent leaves its
# XDP, TC and cgroup links pinned under /sys/fs/bpf/ebpfsentinel-links when it
# stops, so enforcement would otherwise outlive the package until reboot.
set -eu

case "${1:-}" in
  upgrade|1) exit 0 ;;
esac

# The agent unit refuses `systemctl stop`; its own stop command is the way
# down, recorded under "package removal" and leaving the unit inactive (status 79), the
# warden following through its binding. Should the command not be answered (an
# API reconfigured beyond the key the agent drew for itself), a runtime drop-in
# lifts the refusal for this one stop, which the agent raises as an edit to its
# unit if it is still running to see it.
stop_agent() {
  systemctl is-active --quiet ebpfsentinel.service || return 0
  if ! /usr/bin/ebpfsentinel-agent stop --reason "$1" >/dev/null 2>&1; then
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
  stop_agent "package removal"
  systemctl disable ebpfsentinel.service ebpfsentinel-warden.service || true
fi

# The binary is still in place here, so it removes what it pinned: links, held
# programs and maps. Run without the warden's socket, as root, so it unlinks
# from the node's bpffs itself. postrm sweeps the same directories after, for a
# binary that could not run.
if [ -x /usr/bin/ebpfsentinel-agent ]; then
  env -u EBPFSENTINEL_WARDEN_SOCK /usr/bin/ebpfsentinel-agent uninstall || true
fi
