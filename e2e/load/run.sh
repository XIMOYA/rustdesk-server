#!/bin/bash
# run.sh <set>: compared builds always run one after another on the same machine, the order turned round each time
set -u
cd "$(dirname "$0")"; one() { python3 stress.py "$@"; }
four() { # <test> <args after the mode>
  t=$1; shift; order="before:plain after:plain before:sealed after:sealed"; [ $((R % 2)) = 0 ] && order="after:sealed before:sealed after:plain before:plain"
  for v in $order; do one $t ${v%:*} ${v#*:} "$@"; done; }
echo "cores $(nproc), memory $(free -g | awk 'NR==2{print $2}') GB, receive buffer $(cat /proc/sys/net/core/rmem_default)/$(cat /proc/sys/net/core/rmem_max), files $(ulimit -n)"
case $1 in
smoke) one scale after sealed 500 5 30; one scale before sealed 500 5 30; LOSS=0.2 DELAY=20-200 one scale after sealed 500 5 30; CHURN=0.05,0.05 one soak after sealed 500 60 3; one flood after sealed 500 hello 20000 10;;
scale50) for R in 1 2 3; do four scale 50000 60 180; one scale after mixed 50000 60 180; done;;
scale200) for R in 1 2; do four scale 100000 120 300; done; R=1; four scale 200000 240 480;;
storm) for R in 1 2; do four storm 10000 20; four storm 50000 60; done; R=1; four storm 100000 120;;
buffer) for R in 1 2; do four storm 50000 60; for v in "after plain" "after sealed"; do RMEM=52428800 one storm $v 50000 60; done; done;;
swap) for n in 10000 50000; do one swap before sealed $n 60 after; one swap after sealed $n 60 before; one swap before plain $n 60 after; one swap after plain $n 60 before; done;;
flood) for R in 1 2; do for k in "hello 20000" "hello 60000" "junk 60000" "data 60000" "plain 20000"; do four flood 2000 $k 60; done; done;;
net) for R in 1 2; do for l in 0.05 0.2 0.5; do export LOSS=$l DELAY=20-200; four scale 5000 20 300; done; done;;
soak) export CHURN=0.02,0.01; one soak after sealed 5000 9000 3; one soak before plain 5000 3600 3; one soak after plain 5000 3600 3;;
esac
echo "SET-$1-DONE"
