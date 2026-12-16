#!/usr/bin/env bash
# Run secai module 4 over the SEVRA subset. Keys are read from the environment the CALLER sets
# inline (never stored here). Usage:
#   ANTHROPIC_API_KEY=... ANTHROPIC_AUTH_TOKEN=... ANTHROPIC_BASE_URL=... bash runner.sh <pipeline|agent> <out_root>
set -u
HARNESS="/private/tmp/claude-501/s/292719896451/scratchpad/sevra_harness"
MODE="$1"; OUT_ROOT="$2"; IDS="${3:-$HARNESS/subset_ids.txt}"
source /Users/maccuaphuc/Desktop/AI-for-security-testing/.venv/bin/activate
cd /Users/maccuaphuc/Desktop/AI-for-security-testing   # secai is a local package, importable from the repo root
REPOS="/private/tmp/claude-501/s/292719896451/scratchpad/case_repos"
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
  echo "[$i] $MODE: $id"
  SECAI_STRUCTURED_MAX_TOKENS=64000 \
  python -m secai --provider anthropic --model deepseek-v4.1-flash $AGENT_FLAG --out "$outdir" \
        pr "$REPOS/$id" --base sevra_base --head sevra_head \
        > "$outdir/stdout.log" 2> "$outdir/stderr.log"
  tail -n 2 "$outdir/stderr.log" | sed 's/^/    /'
done < "$IDS"
echo "done $MODE: $i cases"
