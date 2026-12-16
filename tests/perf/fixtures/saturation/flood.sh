#!/bin/bash
# flood.sh <threads> <seconds> <frame> <dport> <src_min> <src_max> - pktgen
# from vp0 (namespace sat-pg) into vh0, one thread per queue, UDP to one
# destination port from source addresses drawn in [src_min, src_max] and
# random source ports. Prints one JSON object: packets a second received on
# vh0, the share of CPU time spent in softirq and the share busy, and the
# UDP datagrams the node answered as sent to no listener (Udp NoPorts), which
# counts what every side let through to the UDP layer.
set -eu
T="$1" D="$2" SZ=$(( $3 - 4 )) DPORT="$4" SMIN="$5" SMAX="$6"
P=/proc/net/pktgen
MAC="$(cat /sys/class/net/vh0/address)"
pg() { ip netns exec sat-pg sh -c "echo '$2' > $P/$1"; }
noports() { awk '/^Udp:/ { if (h) { print $3; exit } h = 1 }' /proc/net/snmp; }
pg pgctrl reset
for ((t = 0; t < T; t++)); do
    pg "kpktgend_$t" rem_device_all
    pg "kpktgend_$t" "add_device vp0@$t"
    d="vp0@$t"
    for c in "count 0" "clone_skb 0" "pkt_size $SZ" "delay 0" \
        "dst 10.99.0.1" "dst_mac $MAC" "udp_dst_min $DPORT" "udp_dst_max $DPORT" \
        "udp_src_min 40000" "udp_src_max 40999" "src_min $SMIN" "src_max $SMAX" \
        "queue_map_min $t" "queue_map_max $t" "flag UDPSRC_RND"; do
        pg "$d" "$c"
    done
done
r0="$(cat /sys/class/net/vh0/statistics/rx_packets)"
n0="$(noports)"
read -ra c0 < <(grep '^cpu ' /proc/stat)
ip netns exec sat-pg sh -c "echo start > $P/pgctrl" &
sleep "$D"
ip netns exec sat-pg sh -c "echo stop > $P/pgctrl" || true
wait || true
read -ra c1 < <(grep '^cpu ' /proc/stat)
r1="$(cat /sys/class/net/vh0/statistics/rx_packets)"
n1="$(noports)"
tot=0
for i in 1 2 3 4 5 6 7 8; do tot=$(( tot + c1[i] - c0[i] )); done
awk -v r=$(( r1 - r0 )) -v d="$D" -v n=$(( n1 - n0 )) -v si=$(( c1[7] - c0[7] )) \
    -v idle=$(( c1[4] - c0[4] )) -v tot="$tot" \
    'BEGIN { printf "{\"rx_pps\":%d,\"passed\":%d,\"received\":%d,\"softirq_share\":%.3f,\"busy\":%.3f}\n", r / d, n, r, si / tot, 1 - idle / tot }'
