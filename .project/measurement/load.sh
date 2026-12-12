#!/bin/bash
# usage: load.sh <count> [config]
COUNT=${1:-200}
CFG=${2:-/tmp/dhx/dhxpro.yaml}
BIN=${BIN:-/home/claude/dhxpro/target/release}
rm -f /tmp/dhx/state.feox /tmp/dhx/state.feox.lock /tmp/dhx/state.wal /tmp/dhx/state.wal.lock /tmp/dhx/ctl.sock
$BIN/dhxpro --config $CFG >/tmp/dhx/daemon.log 2>&1 &
PID=$!
sleep 2
disk() { awk '{print $5, $7}' /sys/block/vda/stat; }
rss() { grep -E "VmRSS|VmHWM|RssAnon" /proc/$PID/status | tr -s '\t ' ' ' | tr '\n' ';'; }
cpu() { for t in /proc/$PID/task/*; do awk '{print $14+$15}' $t/stat; done | awk '{s+=$1} END{print s}'; }
sync; sleep 1
D0=($(disk)); echo "before: $(rss) cpu_ticks=$(cpu)"
ip netns exec cl python3 /tmp/dhx/client.py vB $COUNT
sleep 3
D1=($(disk)); echo "after : $(rss) cpu_ticks=$(cpu)"
W=$((D1[0]-D0[0])); S=$((D1[1]-D0[1]))
echo "device write requests: $W  sectors(512B): $S = $((S/2)) KiB  => $((S/2/COUNT)) KiB per lease, $((W*100/COUNT)) req per 100 leases"
echo "threads: $(ls /proc/$PID/task | wc -l)"
for t in /proc/$PID/task/*; do echo "  tid $(basename $t) $(tr " " _ < $t/comm): cpu_ticks=$(awk '{print $14+$15}' $t/stat) (utime=$(awk '{print $14}' $t/stat) stime=$(awk '{print $15}' $t/stat))"; done
$BIN/dhxtool --config $CFG status 2>&1 | head -12
kill -TERM $PID; sleep 2; wait $PID 2>/dev/null
echo "--- daemon log tail"; tail -3 /tmp/dhx/daemon.log
