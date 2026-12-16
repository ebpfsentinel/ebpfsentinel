# saturation.bash - shared by the saturation suites (perf/17, perf/18): the
# wipe between sides and one measured cell. Loaded after ebpf_helpers.

SAT_IFACE=vh0

# sat_clear - no agent, no pinned hook, no ruleset. A stopped agent's pinned
# links keep enforcing on purpose, so the agent goes through its uninstall.
sat_clear() {
    stop_ebpf_agent >/dev/null 2>&1 || true
    env -u EBPFSENTINEL_WARDEN_SOCK /tmp/ebpfsentinel-agent-staged uninstall >/dev/null 2>&1 || true
    ip link set dev "$SAT_IFACE" xdp off 2>/dev/null || true
    nft delete table inet baseline 2>/dev/null || true
    nft delete table ip baseline_raw 2>/dev/null || true
    iptables -D INPUT -i "$SAT_IFACE" -j BASELINE 2>/dev/null || true
    iptables -F BASELINE 2>/dev/null || true
    iptables -X BASELINE 2>/dev/null || true
}

# sat_cell <threads> <window_s> <dport> <src_min> <src_max> - three windows
# of flood.sh; prints one JSON object: the median packets a second received,
# each window's rate, the median softirq and busy shares, and the packets
# received and let through to the UDP layer over the three windows.
sat_cell() {
    local threads="$1" window="$2" dport="$3" smin="$4" smax="$5" w out runs=()
    for w in 1 2 3; do
        out="$(bash "${FIXTURE_DIR}/saturation/flood.sh" "$threads" "$window" 64 "$dport" "$smin" "$smax" 2>/dev/null)" || return 1
        runs+=("$out")
    done
    printf '%s\n' "${runs[@]}" | jq -sc '{
        rx_pps: ([.[].rx_pps] | sort | .[1]), windows_pps: [.[].rx_pps],
        softirq_share: ([.[].softirq_share] | sort | .[1]), busy: ([.[].busy] | sort | .[1]),
        received: ([.[].received] | add), passed: ([.[].passed] | add)}'
}
