#!/bin/bash
# usage: scale.sh <bindir> <count>
BIN=$1; N=$2
ip netns del cl 2>/dev/null; ip link del vA 2>/dev/null
ip netns add cl && ip link add vA type veth peer name vB && ip link set vB netns cl && ip netns exec cl ip link set vB up && ip addr add 10.77.0.1/20 dev vA && ip link set vA up
rm -f /tmp/dhx/state.feox /tmp/dhx/state.feox.lock /tmp/dhx/state.wal /tmp/dhx/state.wal.lock /tmp/dhx/ctl.sock
$BIN/dhxpro --config ${CFG:-/tmp/dhx/big.yaml} >/tmp/dhx/d.log 2>&1 &
PID=$!; sleep 2
SERVER_IP=10.77.0.1 ip netns exec cl python3 /tmp/dhx/client.py vB $N
for t in /proc/$PID/task/*; do echo "  $(tr ' ' _ < $t/comm): utime=$(awk '{print $14}' $t/stat) stime=$(awk '{print $15}' $t/stat)"; done
grep -E "VmRSS|RssAnon" /proc/$PID/status | tr -s '\t ' ' ' | tr '\n' ';'; echo
kill -TERM $PID; wait $PID 2>/dev/null
