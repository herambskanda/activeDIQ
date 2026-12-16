#!/usr/bin/env bash
# M2a screenshot scenes 1b and 3c: crop the proof logs into short text files to photograph (grep only, read-only).
#   crop-logs.sh [out-dir]     default out-dir: ./crop-out
# Writes s1-connector-log.txt (scene 1b) and s3-p95-table.txt (scene 3c). Logs hold no secrets (lines are
# connector and latency messages); only the matching lines are copied, never the whole file.
set -euo pipefail
out=${1:-crop-out}
f1=${F1_LOG:-/home/khushi/AD/workflow/logs/m2a-dc1-f1/run.log}
p95=${P95_LOG:-/home/khushi/AD/workflow/logs/m2a-p95-night10.log}
for f in "$f1" "$p95"; do [ -r "$f" ] || { echo "cannot read $f" >&2; exit 1; }; done
mkdir -p "$out"
grep -E 'dc1 \(VM 119\) started|directory session reopened|recovered [0-9.]+m?s after|latched: 5 calls over 15 s' "$f1" \
  | cut -c1-200 > "$out/s1-connector-log.txt"
grep -E 'pg1[68] (admin|scoped) +[a-z0-9]+ +p95 .* ok$' "$p95" | sed -E 's/^ *latency_pg_test.go:[0-9]+: //' \
  > "$out/s3-p95-table.txt"
n=$(wc -l < "$out/s3-p95-table.txt")
[ "$n" -eq 24 ] || echo "warning: expected 24 ok rows, found $n" >&2
wc -l "$out"/s1-connector-log.txt "$out"/s3-p95-table.txt
