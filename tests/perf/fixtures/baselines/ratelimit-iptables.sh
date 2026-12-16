#!/usr/bin/env bash
# ratelimit-iptables.sh <rate_pps> <burst> <iface>
# Print an iptables-restore document dropping, per source address, the UDP
# packets above <rate_pps> a second with a bucket of <burst> packets: one
# hashlimit rule in a chain jumped to from INPUT. Loads through iptables
# (nft backend) and iptables-legacy alike.
#
# Follows the hashlimit match of iptables-extensions(8)
# (https://ipset.netfilter.org/iptables-extensions.man.html#lbAY): mode srcip,
# "--hashlimit-above" to match what exceeds the rate, a table sized for the
# sources the run sends (--hashlimit-htable-size and -max).
set -euo pipefail
rate="${1:?usage: ratelimit-iptables.sh <rate_pps> <burst> <iface>}"
burst="${2:?}" iface="${3:?}"
echo '*filter'
echo ':BASELINE - [0:0]'
echo "-A INPUT -i ${iface} -j BASELINE"
echo "-A BASELINE -p udp -m hashlimit --hashlimit-name baseline --hashlimit-mode srcip --hashlimit-above ${rate}/sec --hashlimit-burst ${burst} --hashlimit-htable-size 65536 --hashlimit-htable-max 131072 -j DROP"
echo 'COMMIT'
