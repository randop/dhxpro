#!/bin/sh
# usage: dhx-snap.sh [seconds]   (POSIX sh; works on BusyBox ash and Arch)
PID=${PID:-$(pidof dhxpro 2>/dev/null || pgrep -x dhxpro)}; N=${1:-10}
snap() { for t in /proc/$PID/task/*; do
  printf '%s %s %s %s\n' "$(tr ' ' _ < $t/comm)" \
    "$(awk '/^voluntary_ctxt/{print $2}' $t/status)" \
    "$(awk '{print $14+$15}' $t/stat)" "${t##*/}"; done; }
snap > /tmp/s1; sleep "$N"; snap > /tmp/s2
paste /tmp/s1 /tmp/s2 | awk -v n="$N" '{printf "%-18s wakeups/s=%5.1f cpu_ticks/s=%5.2f\n",$1,($6-$2)/n,($7-$3)/n}'
echo "fds: $(ls /proc/$PID/fd | wc -l)  sockets: $(ls -l /proc/$PID/fd | grep -c 'socket:')"
grep -E 'VmRSS|VmHWM|RssAnon' /proc/$PID/status
