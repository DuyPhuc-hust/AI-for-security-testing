#!/usr/bin/env bash
# Download third-party evaluation targets at PINNED commits into a git-ignored directory.
# The code is deliberately NOT committed to this repository: OWASP Benchmark is GPL-3.0 and must not be
# redistributed inside an MIT-style project. The apps are intentionally vulnerable - only ever scan them
# statically; never start them, and never expose them to a network.
#
#   scripts/fetch_targets.sh [benchmarkpython|vulpy|nodegoat|xbow|small|java|all]      (default: all)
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

case "$WHICH" in benchmarkpython|vulpy|nodegoat|xbow|small|java|all) ;; *) echo "usage: $0 [benchmarkpython|vulpy|nodegoat|xbow|small|java|all]" >&2; exit 2;; esac
# OWASP Benchmark for Python v0.1 - GPL-3.0 - https://github.com/OWASP-Benchmark/BenchmarkPython
[ "$WHICH" = vulpy ] || [ "$WHICH" = nodegoat ] || [ "$WHICH" = xbow ] || [ "$WHICH" = small ] || [ "$WHICH" = java ] || fetch BenchmarkPython https://github.com/OWASP-Benchmark/BenchmarkPython f1291485808b66e20ddb6b01b10dc71b3df8c8ba
# vulpy - MIT, (c) 2019 Fabian Martinez Portantier - https://github.com/fportantier/vulpy
[ "$WHICH" = benchmarkpython ] || [ "$WHICH" = nodegoat ] || [ "$WHICH" = xbow ] || [ "$WHICH" = small ] || [ "$WHICH" = java ] || fetch vulpy https://github.com/fportantier/vulpy 5249cc8b05a1c37f6b2f757b1cf16a509c327122
# OWASP NodeGoat - Apache-2.0 - a deliberately vulnerable Node.js/Express app (JavaScript): the only non-Python target here, used to show what the language-independent parts of secai
# (sink inventory, file ranking, authz sites) see where the SAST rules (Python only) see nothing. Intentionally vulnerable: scan it statically only.
[ "$WHICH" = benchmarkpython ] || [ "$WHICH" = vulpy ] || [ "$WHICH" = xbow ] || [ "$WHICH" = small ] || [ "$WHICH" = java ] || fetch NodeGoat https://github.com/OWASP/NodeGoat c5cb68a7084e4ae7dcc60e6a98768720a81841e8
# XBOW validation benchmarks - Apache-2.0, (c) 2024- XBOW USA Inc. - 104 web challenges, each with an injected flag; intentionally vulnerable:
# build and run them only through secai's isolated Docker network (see eval/xbow_kit.py), never directly. Not part of `all` (large; needs Docker).
[ "$WHICH" = xbow ] && fetch xbow https://github.com/xbow-engineering/validation-benchmarks a16cb1ba0701b20d63913846536fc7b0672082af
# Four small intentionally vulnerable apps used as an out-of-sample check of the static analysis (eval/ground_truth_{dvna,dvpwa,dsvw,vulnerable_flask_app}.yaml). Statically scan only; never run them.
if [ "$WHICH" = small ] || [ "$WHICH" = all ]; then
  fetch dvna https://github.com/appsecco/dvna 9ba473add536f66ac9007966acb2a775dd31277a                       # MIT
  fetch dvpwa https://github.com/anxolerd/dvpwa a1d8f89fac2e57093189853c6527c2b01fc1d9c1                       # MIT
  fetch dsvw https://github.com/stamparm/DSVW 9ca3c9acf3defa0a6148d40e5f5cebeb5dcbb908                        # Unlicense
  fetch vulnerable_flask_app https://github.com/we45/Vulnerable-Flask-App b6a4f97afd466e83e1f60781494252dec1c37039   # MIT
fi
# OWASP Benchmark for Java v1.2 - GPL-2.0 - 2740 servlet tests with expectedresults CSV; used only to MEASURE the Java rules (never copied). Not part of `all`.
[ "$WHICH" = java ] && fetch BenchmarkJava https://github.com/OWASP-Benchmark/BenchmarkJava 0119da404a3418bc337beb529b72ae755f018f97
exit 0
