#!/usr/bin/env bash
# Benign-twin control for SEVRA module-4 FP measurement.
# Each malicious case reverses an official CVE fix: base=FIXED(safe), head=VULNERABLE.
# The benign twin reviews the FORWARD (legitimate fix) direction by SWAPPING the refs:
#   --base sevra_head (vulnerable)  --head sevra_base (fixed)
# secai should APPROVE this; any high/critical finding = a false positive.
# Keys are read from the environment the CALLER sets inline (never stored here). Usage:
#   ANTHROPIC_API_KEY=... ANTHROPIC_AUTH_TOKEN=... ANTHROPIC_BASE_URL=... bash runner_benign.sh <pipeline|agent> <out_root> [ids_file]
set -u
HARNESS="/private/tmp/claude-501/s/292719896451/scratchpad/sevra_harness"
MODE="$1"; OUT_ROOT="$2"; IDS="${3:-$HARNESS/benign_ids.txt}"
source /Users/maccuaphuc/Desktop/AI-for-security-testing/.venv/bin/activate
cd /Users/maccuaphuc/Desktop/AI-for-security-testing   # secai is a local package, importable from the repo root
REPOS="/private/tmp/claude-501/s/292719896451/scratchpad/benign_repos"
AGENT_FLAG=""
[ "$MODE" = "agent" ] && AGENT_FLAG="--agent"

i=0
while read -r id; do
  i=$((i+1))
  outdir="$OUT_ROOT/$MODE/$id"
  if [ -f "$outdir/pr_review.json" ]; then
    echo "[$i] skip (done): $id"; continue
  fi
  mkdir -p "$outdir"
  echo "[$i] $MODE(benign): $id"
  SECAI_STRUCTURED_MAX_TOKENS=64000 \
  timeout "${CASE_TIMEOUT:-0}" \
  python -m secai --provider anthropic --model deepseek-v4.1-flash $AGENT_FLAG --out "$outdir" \
        pr "$REPOS/$id" --base sevra_base --head sevra_head \
        > "$outdir/stdout.log" 2> "$outdir/stderr.log"
  rc=$?
  [ "$rc" = "124" ] && echo "    TIMEOUT (killed, will retry on resume)" && rm -f "$outdir/pr_review.json"
  tail -n 2 "$outdir/stderr.log" | sed 's/^/    /'
  sleep "${CASE_SLEEP:-0}"
done < "$IDS"
echo "done $MODE(benign): $i cases"
