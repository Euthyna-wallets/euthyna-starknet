#!/usr/bin/env bash
# The transaction prover keeps the memory of its last proof (~11 GB after one, growing after
# several), so a machine sized for one proof (~13 GB peak) runs out after a few. This restarts the
# container when it is idle (no CPU) and holds more than LIMIT_GB: each proof then starts fresh.
#   CONTAINER=euthyna-prover LIMIT_GB=4 client/prover/restart_idle.sh &
CONTAINER=${CONTAINER:-euthyna-prover}
LIMIT_GB=${LIMIT_GB:-4}
while true; do
  read -r cpu mem <<<"$(docker stats --no-stream --format '{{.CPUPerc}} {{.MemUsage}}' "$CONTAINER" | awk '{gsub("%","",$1); print $1, $2}')"
  gb=$(echo "$mem" | awk '/GiB/{sub("GiB","");print $0} /MiB/{sub("MiB","");print $0/1024}')
  if [ -n "$gb" ] && awk "BEGIN{exit !($gb > $LIMIT_GB && $cpu < 3)}"; then
    sleep 5
    cpu2=$(docker stats --no-stream --format '{{.CPUPerc}}' "$CONTAINER" | tr -d '%')
    if awk "BEGIN{exit !($cpu2 < 3)}"; then
      echo "$(date -Is) idle with ${gb} GB: restart"
      docker restart "$CONTAINER" >/dev/null
    fi
  fi
  sleep 5
done
