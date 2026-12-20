#!/bin/sh
# Runs the prover; when it is idle (no CPU time for 10 s) and holds more than LIMIT_MB, restarts it.
LIMIT_MB=${LIMIT_MB:-4096}
BIN=/app/target/${BUILD_MODE:-release}/starknet_transaction_prover
ticks() { awk '{print $14 + $15}' "/proc/$1/stat" 2>/dev/null || echo 0; }
rss() { awk '/VmRSS/{print int($2/1024)}' "/proc/$1/status" 2>/dev/null || echo 0; }
while true; do
  "$BIN" "$@" &
  pid=$!
  last=$(ticks $pid); idle=0
  while kill -0 $pid 2>/dev/null; do
    sleep 5
    now=$(ticks $pid)
    if [ "$now" = "$last" ]; then idle=$((idle + 5)); else idle=0; fi
    last=$now
    if [ $idle -ge 10 ] && [ "$(rss $pid)" -gt "$LIMIT_MB" ]; then
      echo "supervise: idle with $(rss $pid) MB, restarting"
      kill $pid; wait $pid 2>/dev/null
    fi
  done
  sleep 1
done
