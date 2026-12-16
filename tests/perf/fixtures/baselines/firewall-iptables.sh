#!/usr/bin/env bash
# firewall-iptables.sh <exact|ranged> <count> <first_port> <iface>
# Print an iptables-restore document holding <count> UDP deny rules of the
# given shape (_shape.sh), one rule each, in a chain jumped to from INPUT.
# The same document loads through iptables (nft backend) and iptables-legacy.
#
# Follows iptables(8), iptables-restore(8) and the udp match of
# iptables-extensions(8): https://ipset.netfilter.org/iptables.man.html,
# https://ipset.netfilter.org/iptables-extensions.man.html
# A chain of single rules is what those pages give without ipset; conntrack
# is left as the distribution ships it.
set -euo pipefail
. "$(dirname "$0")/_shape.sh"
shape="${1:?usage: firewall-iptables.sh <exact|ranged> <count> <first_port> <iface>}"
count="${2:?}" first="${3:?}" iface="${4:?}"
echo '*filter'
echo ':BASELINE - [0:0]'
echo "-A INPUT -i ${iface} -j BASELINE"
for ((i = 0; i < count; i++)); do
    read -r net lo hi <<<"$(shape_rule "$shape" "$i" "$count" "$first")"
    src=""
    [ "$net" != "-" ] && src="-s ${net} "
    port="${lo}"
    [ "$lo" != "$hi" ] && port="${lo}:${hi}"
    echo "-A BASELINE ${src}-p udp --dport ${port} -j DROP"
done
echo 'COMMIT'
