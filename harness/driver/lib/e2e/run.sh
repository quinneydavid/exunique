#!/usr/bin/env bash
# End-to-end loopback test: runs echo + sanitizer + driver in-process over //corpus
# plus 8 mutations per corpus case.
set -euo pipefail
out="$("$1" corpus)" || { printf '%s\n' "$out"; exit 1; }
printf '%s\n' "$out"
want="$(find -L corpus -name request.bin | wc -l)"
for mode in strict compat; do
    got="$(printf '%s\n' "$out" | sed -n "s/^PASS sanitizer e2e \[$mode\]: \([0-9]*\) cases.*/\1/p" | tail -1)"
    muts="$(printf '%s\n' "$out" | sed -n "s/^PASS sanitizer e2e \[$mode\]: [0-9]* cases.*+ \([0-9]*\) mutations.*/\1/p" | tail -1)"
    if [ -z "$got" ] || [ "$got" -ne "$want" ] || [ "$want" -lt 1 ]; then
        echo "sanitizer_e2e_test [$mode]: ran ${got:-no} cases, corpus holds $want" >&2
        exit 1
    fi
    if [ -z "$muts" ] || [ "$muts" -lt "$want" ]; then
        echo "sanitizer_e2e_test [$mode]: ran ${muts:-no} mutations, expected at least $want" >&2
        exit 1
    fi
done
