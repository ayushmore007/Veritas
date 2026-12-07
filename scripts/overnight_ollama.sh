#!/usr/bin/env bash
# Real-model (Ollama) Phase 9 run, one experiment at a time, each merged into the real-model report
# as it finishes, so an interrupted night still leaves every completed experiment on disk.
# Run nothing else heavy alongside it: on a 6 GB laptop GPU, CPU contention made the Ollama runner
# drop connections.
set -u
cd "$(dirname "$0")/.."
PY=.venv/Scripts/python.exe
[ -x "$PY" ] || PY=.venv/bin/python
REPORT=data/processed/eval/phase9_report.ollama.json
LOG=data/processed/eval/overnight

run() {  # run <experiment> <max-flows>
  echo "$(date '+%F %T') start $1 (max-flows $2)"
  "$PY" -m veritas.eval.cli --provider ollama --report "$REPORT" \
    run --only "$1" --max-flows "$2" > "$LOG.$1.out.log" 2> "$LOG.$1.err.log"
  echo "$(date '+%F %T') end   $1 exit=$?"
}

declare -A CAP=([detection]=10 [false_alarms]=10 [injection]=6 [evasion]=10 [generalization]=6)
# Default: every experiment. Pass names to run a subset, e.g. to finish an interrupted night.
for exp in "${@:-detection false_alarms injection evasion generalization}"; do
  for e in $exp; do run "$e" "${CAP[$e]}"; done
done
echo "$(date '+%F %T') all done"
