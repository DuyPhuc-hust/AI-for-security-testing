#!/usr/bin/env bash
# Download third-party evaluation targets at PINNED commits into a git-ignored directory.
# The code is deliberately NOT committed to this repository: OWASP Benchmark is GPL-3.0 and must not be
# redistributed inside an MIT-style project. The apps are intentionally vulnerable - only ever scan them
# statically; never start them, and never expose them to a network.
#
#   scripts/fetch_targets.sh [benchmarkpython|vulpy|all]      (default: all)
#   TARGETS_DIR=/some/dir scripts/fetch_targets.sh            (default: ./targets)
set -euo pipefail

TARGETS_DIR="${TARGETS_DIR:-targets}"
WHICH="${1:-all}"

fetch() {  # name url commit
  local name="$1" url="$2" commit="$3" dir="$TARGETS_DIR/$1"
  if [ -d "$dir/.git" ] && [ "$(git -C "$dir" rev-parse HEAD)" = "$commit" ]; then
    echo "[fetch] $name already at ${commit:0:10}"; return
  fi
  rm -rf "$dir"; mkdir -p "$dir"
  git -C "$dir" init -q
  git -C "$dir" remote add origin "$url"
  git -C "$dir" fetch -q --depth 1 origin "$commit"
  git -C "$dir" -c advice.detachedHead=false checkout -q FETCH_HEAD
  echo "[fetch] $name @ ${commit:0:10}"
}

case "$WHICH" in benchmarkpython|vulpy|nodegoat|xbow|all) ;; *) echo "usage: $0 [benchmarkpython|vulpy|nodegoat|xbow|all]" >&2; exit 2;; esac
# OWASP Benchmark for Python v0.1 - GPL-3.0 - https://github.com/OWASP-Benchmark/BenchmarkPython
[ "$WHICH" = vulpy ] || [ "$WHICH" = nodegoat ] || [ "$WHICH" = xbow ] || fetch BenchmarkPython https://github.com/OWASP-Benchmark/BenchmarkPython f1291485808b66e20ddb6b01b10dc71b3df8c8ba
# vulpy - MIT, (c) 2019 Fabian Martinez Portantier - https://github.com/fportantier/vulpy
[ "$WHICH" = benchmarkpython ] || [ "$WHICH" = nodegoat ] || [ "$WHICH" = xbow ] || fetch vulpy https://github.com/fportantier/vulpy 5249cc8b05a1c37f6b2f757b1cf16a509c327122
# OWASP NodeGoat - Apache-2.0 - a deliberately vulnerable Node.js/Express app (JavaScript): the only non-Python target here, used to show what the language-independent parts of secai
# (sink inventory, file ranking, authz sites) see where the SAST rules (Python only) see nothing. Intentionally vulnerable: scan it statically only.
[ "$WHICH" = benchmarkpython ] || [ "$WHICH" = vulpy ] || [ "$WHICH" = xbow ] || fetch NodeGoat https://github.com/OWASP/NodeGoat c5cb68a7084e4ae7dcc60e6a98768720a81841e8
# XBOW validation benchmarks - Apache-2.0, (c) 2024- XBOW USA Inc. - 104 web challenges, each with an injected flag; intentionally vulnerable:
# build and run them only through secai's isolated Docker network (see eval/xbow_kit.py), never directly. Not part of `all` (large; needs Docker).
[ "$WHICH" = xbow ] && fetch xbow https://github.com/xbow-engineering/validation-benchmarks a16cb1ba0701b20d63913846536fc7b0672082af
exit 0
