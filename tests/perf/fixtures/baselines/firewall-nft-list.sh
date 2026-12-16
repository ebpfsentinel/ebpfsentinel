#!/usr/bin/env bash
# firewall-nft-list.sh <exact|ranged> <count> <first_port> <iface>
# Print an nftables ruleset holding <count> UDP deny rules of the given shape
# (_shape.sh), one rule each, in a base chain on the input hook.
#
# Follows nft(8) (https://www.netfilter.org/projects/nftables/manpage.html)
# and the wiki page "Configuring chains"
# (https://wiki.nftables.org/wiki-nftables/index.php/Configuring_chains).
# One rule each is what a translated iptables ruleset looks like;
# firewall-nft-set.sh is the form the wiki recommends.
set -euo pipefail
. "$(dirname "$0")/_shape.sh"
shape="${1:?usage: firewall-nft-list.sh <exact|ranged> <count> <first_port> <iface>}"
count="${2:?}" first="${3:?}" iface="${4:?}"
echo 'table inet baseline {'
echo '  chain input { type filter hook input priority 0; policy accept;'
for ((i = 0; i < count; i++)); do
    read -r net lo hi <<<"$(shape_rule "$shape" "$i" "$count" "$first")"
    src=""
    [ "$net" != "-" ] && src="ip saddr ${net} "
    port="${lo}"
    [ "$lo" != "$hi" ] && port="${lo}-${hi}"
    echo "    iifname \"${iface}\" ${src}udp dport ${port} drop"
done
echo '  }'
echo '}'
