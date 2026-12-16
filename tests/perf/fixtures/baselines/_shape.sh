# _shape.sh - the two rule shapes every firewall generator writes, sourced.
#
# exact   rule i denies UDP to destination port FIRST + i.
# ranged  rule i denies UDP from 10.<i/256>.<i%256>.0/24 to ports
#         RANGE_LO-RANGE_HI; the last rule names the sending network instead,
#         and the narrower range LAST_LO-LAST_HI, so traffic from the sender
#         to LAST_LO + 5 is matched by the last rule and by no earlier one.
RANGE_LO=20000
RANGE_HI=29999
LAST_LO=30000
LAST_HI=30009
SENDER_NET="${SENDER_NET:-192.168.56.0/24}"

# shape_rule <shape> <i> <count> <first>: echo "<cidr-or-empty> <lo> <hi>"
shape_rule() {
    local shape="$1" i="$2" count="$3" first="$4"
    if [ "$shape" = "exact" ]; then
        echo "- $((first + i)) $((first + i))"
    elif [ "$i" -eq $((count - 1)) ]; then
        echo "${SENDER_NET} ${LAST_LO} ${LAST_HI}"
    else
        echo "10.$((i / 256)).$((i % 256)).0/24 ${RANGE_LO} ${RANGE_HI}"
    fi
}
