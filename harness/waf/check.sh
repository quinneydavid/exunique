#!/usr/bin/env bash
# Judges one WAF export run (`make waf`): usage check.sh MODE OUT_DIR RULES_JSON KNOWN_TSV
# Fails on any over-reject (the export refused a request check() accepts), and on any reject case the WAF let
# through whose rule is exported, unless waf/known.tsv lists that target, mode and case with the reason.
# Cases whose rule isn't exportable (framing, state, config, server-limit) are expected to pass and only counted.
# Mutations (`<id>~<k>.<op>`) fail only on an over-reject: check() names a mutation's first violation, which the
# engine's server often changed before the rules ran, so the others are listed as "let through".
set -euo pipefail
mode="$1" out="$2" rules="$3" known="$4"
fail=0
for report in "$out"/*.json; do
    target="$(basename "$report" .json)"
    rows="$(jq -r --slurpfile r "$rules" '
        ($r[0].rules | map({(.code): .export}) | add) as $export
        | .[]
        | [.id, .oracle.verdict, (.oracle.reason // "-"), .class,
           (if .oracle.verdict == "reject" then ($export[.oracle.reason] // "?") else "-" end),
           (.target_status // "-")]
        | @tsv' "$report")"
    refused=0 exported=0 not_exportable=0 known_n=0 accepts=0 through=0
    while IFS=$'\t' read -r id verdict reason class export status; do
        if [ "$verdict" = accept ]; then
            accepts=$((accepts + 1))
            # How the proxy rewrites what it forwards (divergent) is its own business; the rules only refuse.
            # A refusal is a 4xx or 5xx answer; anything else (nginx answering 100 Continue and waiting for a body
            # that never comes) is the server's doing, not a rule's.
            if [ "$class" = over-reject ]; then
                if [[ "$status" =~ ^HTTP/1\.[01]\ [45] ]]; then
                    echo "FAIL $target $mode $id: refused a request check() accepts ($status)"; fail=1
                else
                    echo "note $target $mode $id: not forwarded, but no rule refused it ($status)"
                fi
            fi
            continue
        fi
        case "$export" in
            secrule|partial) exported=$((exported + 1)) ;;
            *) not_exportable=$((not_exportable + 1)); continue ;;
        esac
        if [ "$class" = agree-reject ]; then
            refused=$((refused + 1))
        elif [[ "$id" == *"~"* ]]; then
            through=$((through + 1)); echo "  let through: $target $mode $id ($reason, $class)"
        elif grep -q -P "^\Q$target\E\t(\Q$mode\E|both)\t\Q$id\E\t" "$known"; then
            known_n=$((known_n + 1))
        else
            echo "FAIL $target $mode $id: $class, but $reason is exported"; fail=1
        fi
    done <<< "$rows"
    echo "$target $mode: $refused of $exported cases with an exported rule refused ($known_n known gaps, $through mutations let through), $accepts accepts, $not_exportable cases need the sanitizer hop"
done
exit "$fail"
