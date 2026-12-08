#!/bin/sh
# Run inside a Linux container with NET_RAW and NET_ADMIN (see README.md).
# For each scent binary, flood UDP over loopback while it captures, and
# print what it counted, what it says the kernel dropped, and what the
# kernel dropped before any socket saw the packets.
#   /b/scent-before, /b/scent-after: the binaries; /a/kernel-bench: this tool.
ip=$(hostname -i | awk '{print $1}')
T=${T:-2}; ROUNDS=${ROUNDS:-3}; D=8
backlog() { total=0; for h in $(awk '{print $2}' /proc/net/softnet_stat); do total=$((total + 0x$h)); done; echo $total; }
for r in $(seq 1 "$ROUNDS"); do
  for side in before after; do
    b0=$(backlog)
    ( /b/scent-$side watch -d ${D}s --format json > /tmp/$side.json 2>/dev/null ) &
    sleep 0.5
    gen=$(/a/kernel-bench gen "$ip" "$T" $D | awk '{print $3}')
    wait
    b1=$(backlog)
    p=$(grep -m1 '"packets"' /tmp/$side.json | tr -dc 0-9)
    d=$(grep -m1 '"drops"' /tmp/$side.json | tr -dc 0-9)
    echo "$side round $r: generator $gen pps, scent counted $((p / D)) pps, scent-reported drops $((d / D)) pps, backlog drops $(((b1 - b0) / D)) pps"
  done
done
# The ceiling: readers that do nothing with the packets.
for mode in recvmsg recvmmsg; do /a/kernel-bench sink $mode $D & /a/kernel-bench gen "$ip" "$T" $D >/dev/null; wait; done
