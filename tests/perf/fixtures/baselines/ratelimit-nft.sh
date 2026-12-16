#!/usr/bin/env bash
# ratelimit-nft.sh <rate_pps> <burst> <iface> [notrack]
# Print an nftables ruleset dropping, per source address, the UDP packets
# above <rate_pps> a second with a bucket of <burst> packets, through a
# dynamic set updated from the packet path. With "notrack", a raw-priority
# prerouting chain also takes UDP out of connection tracking.
#
# Follows the wiki pages "Meters" and "Sets" (dynamic sets with a limit
# statement, https://wiki.nftables.org/wiki-nftables/index.php/Meters,
# https://wiki.nftables.org/wiki-nftables/index.php/Sets) and nft(8) on
# "limit rate over".
set -euo pipefail
rate="${1:?usage: ratelimit-nft.sh <rate_pps> <burst> <iface> [notrack]}"
burst="${2:?}" iface="${3:?}"
echo 'table inet baseline {'
echo '  set rl { type ipv4_addr; size 131072; flags dynamic, timeout; timeout 60s; }'
echo '  chain input { type filter hook input priority 0; policy accept;'
echo "    iifname \"${iface}\" meta l4proto udp update @rl { ip saddr limit rate over ${rate}/second burst ${burst} packets } drop"
echo '  }'
echo '}'
if [ "${4:-}" = "notrack" ]; then
    echo 'table ip baseline_raw {'
    echo '  chain prerouting { type filter hook prerouting priority raw; policy accept;'
    echo "    iifname \"${iface}\" meta l4proto udp notrack"
    echo '  }'
    echo '}'
fi
