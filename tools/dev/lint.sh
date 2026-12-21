#!/usr/bin/env bash
# Corpus hygiene: .bin files must be git-binary, and every case needs its request.bin.
set -euo pipefail
cd "$(dirname "$0")/../.."
status=0
while IFS= read -r line; do
  case "$line" in
    *": binary: set") ;;
    *) echo "not marked binary: $line"; status=1 ;;
  esac
done < <(git ls-files 'corpus/**/*.bin' | git check-attr --stdin binary)
while IFS= read -r toml; do
  dir=$(dirname "$toml")
  [ -f "$dir/request.bin" ] || { echo "$dir: missing request.bin"; status=1; }
done < <(git ls-files 'corpus/**/case.toml')
[ "$status" -eq 0 ] && echo "lint ok"
exit "$status"
