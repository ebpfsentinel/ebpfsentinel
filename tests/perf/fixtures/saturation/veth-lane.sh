#!/bin/bash
# veth-lane.sh up|down - the saturation lane of perf/17: a veth pair with four
# queues each way, vh0 on the node and vp0 in network namespace sat-pg, where
# pktgen sends one thread per queue. Four queues spread the receive work over
# four CPUs, so a side is measured at the rate it drops at when the node gives
# it every core, not at what one queue's softirq reaches.
set -eu
case "${1:-up}" in
    up)
        modprobe pktgen
        ip netns del sat-pg 2>/dev/null || true
        ip link del vh0 2>/dev/null || true
        ip netns add sat-pg
        ip link add vh0 numtxqueues 4 numrxqueues 4 type veth peer name vp0 numtxqueues 4 numrxqueues 4
        ip link set vp0 netns sat-pg
        ip addr add 10.99.0.1/24 dev vh0
        ip link set vh0 up
        ip netns exec sat-pg ip addr add 10.99.0.2/24 dev vp0
        ip netns exec sat-pg ip link set vp0 up
        ;;
    down)
        ip link del vh0 2>/dev/null || true
        ip netns del sat-pg 2>/dev/null || true
        ;;
esac
