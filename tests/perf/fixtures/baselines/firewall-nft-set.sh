#!/usr/bin/env bash
# firewall-nft-set.sh <exact|ranged> <count> <first_port> <iface> [notrack]
# Print an nftables ruleset holding the <count> UDP deny rules of the given
# shape (_shape.sh) as one rule looking the packet up in a named set: ports
# for exact, a concatenated interval set of source network and port range
# for ranged. With "notrack", a raw-priority prerouting chain also takes UDP
# out of connection tracking (SSH stays tracked), the stateless row.
#
# Follows the wiki pages "Sets"
# (https://wiki.nftables.org/wiki-nftables/index.php/Sets), "Concatenations"
# (https://wiki.nftables.org/wiki-nftables/index.php/Concatenations) and
# "Setting packet connection tracking metainformation"
# (https://wiki.nftables.org/wiki-nftables/index.php/Setting_packet_connection_tracking_metainformation).
set -euo pipefail
. "$(dirname "$0")/_shape.sh"
shape="${1:?usage: firewall-nft-set.sh <exact|ranged> <count> <first_port> <iface> [notrack]}"
count="${2:?}" first="${3:?}" iface="${4:?}"
echo 'table inet baseline {'
if [ "$shape" = "exact" ]; then
    echo "  set rules { type inet_service; elements = { $(seq -s ', ' "$first" $((first + count - 1))) } }"
    match="udp dport @rules"
else
    echo '  set rules { type ipv4_addr . inet_service; flags interval; elements = {'
    for ((i = 0; i < count; i++)); do
        read -r net lo hi <<<"$(shape_rule "$shape" "$i" "$count" "$first")"
        sep=","
        [ "$i" -eq $((count - 1)) ] && sep=""
        echo "    ${net} . ${lo}-${hi}${sep}"
    done
    echo '  } }'
    match="ip saddr . udp dport @rules"
fi
echo '  chain input { type filter hook input priority 0; policy accept;'
echo "    iifname \"${iface}\" ${match} drop"
echo '  }'
echo '}'
if [ "${5:-}" = "notrack" ]; then
    echo 'table ip baseline_raw {'
    echo '  chain prerouting { type filter hook prerouting priority raw; policy accept;'
    echo "    iifname \"${iface}\" meta l4proto udp notrack"
    echo '  }'
    echo '}'
fi
