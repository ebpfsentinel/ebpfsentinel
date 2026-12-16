#!/usr/bin/env bash
# lb-ipvs.sh <vip> <backend_addr> <port>:<backend_port>[,<backend_port>...]...
# Print the ipvsadm commands, one per line, of the services the run
# compares: for each argument a TCP virtual service on <vip>:<port>,
# round-robin (-s rr), with each backend port as a real server reached by
# masquerading (-m), the agent's dnat mode.
#
# Follows ipvsadm(8) (https://linux.die.net/man/8/ipvsadm) and the LVS-NAT
# section of the LVS documentation
# (http://www.linuxvirtualserver.org/VS-NAT.html).
set -euo pipefail
vip="${1:?usage: lb-ipvs.sh <vip> <backend_addr> <port>:<backend_port>[,...]...}"
backend="${2:?}"
shift 2
for svc in "$@"; do
    port="${svc%%:*}"
    echo "ipvsadm -A -t ${vip}:${port} -s rr"
    IFS=',' read -ra bports <<<"${svc#*:}"
    for bp in "${bports[@]}"; do
        echo "ipvsadm -a -t ${vip}:${port} -r ${backend}:${bp} -m"
    done
done
