#!/usr/bin/env bash
# Run every ProVerif model in models/ and store the output in logs_rerun/.
# Usage: ./run_all.sh [parallel_jobs]   (default 2)
set -euo pipefail
JOBS="${1:-2}"
mkdir -p logs_rerun
ls models/*.pv | xargs -P "$JOBS" -I{} bash -c '
  f="{}"; b=$(basename "$f" .pv); s=$(date +%s)
  proverif "$f" > "logs_rerun/$b.out" 2>&1 || true
  echo "$b: $(( $(date +%s) - s )) s"
  grep "^RESULT" "logs_rerun/$b.out" || echo "  (no result)"
'
