#!/usr/bin/env bash
# Runs the Rattle-built corpus runner over corpus/ (a Bazel test; cwd is the runfiles root). The runner fails
# when it finds no case; this also refuses a run that checked fewer cases than the corpus holds.
set -euo pipefail
out="$("$1" corpus)" || { printf '%s\n' "$out"; exit 1; }
printf '%s\n' "$out"
want="$(find -L corpus -name case.toml | wc -l)"
got="$(printf '%s\n' "$out" | sed -n 's/^\([0-9]*\) cases, .*/\1/p' | tail -1)"
if [ -z "$got" ] || [ "$got" -ne "$want" ] || [ "$want" -lt 1 ]; then
    echo "corpus_test: ran ${got:-no} cases, corpus holds $want" >&2
    exit 1
fi
