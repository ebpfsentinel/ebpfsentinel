#!/usr/bin/env bash
# lb-haproxy.sh <vip> <backend_addr> <port>:<backend_port>[,<backend_port>...]...
# Print an HAProxy configuration with, for each argument, a mode tcp
# frontend on <vip>:<port> and a round-robin backend of the backend ports.
# No health check, as neither the agent nor IPVS runs one in this run.
#
# Follows the HAProxy 2.8 configuration manual
# (https://docs.haproxy.org/2.8/configuration.html): "mode tcp", "balance
# roundrobin", the timeouts it requires, maxconn above what the run opens.
set -euo pipefail
vip="${1:?usage: lb-haproxy.sh <vip> <backend_addr> <port>:<backend_port>[,...]...}"
backend="${2:?}"
shift 2
cat <<CFG
global
    maxconn 100000
    nbthread $(nproc 2>/dev/null || echo 4)

defaults
    mode tcp
    timeout connect 5s
    timeout client 60s
    timeout server 60s
    maxconn 100000
CFG
for svc in "$@"; do
    port="${svc%%:*}"
    IFS=',' read -ra bports <<<"${svc#*:}"
    echo
    echo "frontend fe_${port}"
    echo "    bind ${vip}:${port}"
    echo "    default_backend be_${port}"
    echo
    echo "backend be_${port}"
    echo "    balance roundrobin"
    for bp in "${bports[@]}"; do
        echo "    server s${bp} ${backend}:${bp}"
    done
done
