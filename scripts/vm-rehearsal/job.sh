#!/usr/bin/env bash
# The queue's job around a rehearsal on devbox: starts it, prints where the setup stands every half minute, ends when the container is gone.
#   runq run --detach --place devbox --need mem=3584M,cpu=6 --why "..." -- bash scripts/vm-rehearsal/job.sh <dir on that host>
set -euo pipefail
DIR=$1
bash "$DIR/rehearse.sh" up "$DIR"
while docker ps --format '{{.Names}}' | grep -qx kbreh; do
  step=$(docker exec -e KBH_TIMEOUT=20 kbreh python3 /in/guest.py 'cat /var/lib/kb-bootstrap/step' 2>/dev/null | tail -1 || true)
  echo "$(date +%T) step: ${step:-no answer yet}"
  sleep 30
done
