#!/usr/bin/env bash
# lb-nft-dnat.sh <vip> <backend_addr> <port>:<backend_port>[,<backend_port>...]...
# Print an nftables ruleset translating, for each argument, TCP to
# <vip>:<port> towards the backend ports in turn (numgen inc), the agent's
# dnat mode and round robin.
#
# Follows the wiki pages "Performing Network Address Translation (NAT)" and
# "Load balancing" (https://wiki.nftables.org/wiki-nftables/index.php/Performing_Network_Address_Translation_(NAT),
# https://wiki.nftables.org/wiki-nftables/index.php/Load_balancing), the
# shape kube-proxy's nftables mode writes, without the masquerade it adds
# for traffic from the node itself, which this run does not send.
set -euo pipefail
vip="${1:?usage: lb-nft-dnat.sh <vip> <backend_addr> <port>:<backend_port>[,...]...}"
backend="${2:?}"
shift 2
echo 'table ip baseline_lb {'
echo '  chain prerouting { type nat hook prerouting priority dstnat; policy accept;'
for svc in "$@"; do
    port="${svc%%:*}"
    IFS=',' read -ra bports <<<"${svc#*:}"
    map=""
    for i in "${!bports[@]}"; do
        [ -n "$map" ] && map="${map}, "
        map="${map}${i} : ${backend} . ${bports[$i]}"
    done
    echo "    ip daddr ${vip} tcp dport ${port} dnat ip to numgen inc mod ${#bports[@]} map { ${map} }"
done
echo '  }'
echo '}'
