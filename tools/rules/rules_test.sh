#!/usr/bin/env bash
# Runs rulegen --check from the runfiles root (a Bazel test): the committed RULES.md, rules/rules.json and
# rules/modsecurity/*.conf must be exactly what rules/catalogue.toml, core's reason codes and corpus/ give.
set -euo pipefail
exec "$1" --check --catalogue rules/catalogue.toml --corpus corpus --out .
