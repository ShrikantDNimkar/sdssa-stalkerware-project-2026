#!/bin/sh
# Run the full static-analysis pipeline on the three stalkerware samples.
# Usage: bash tools/run_analysis.sh <samples_dir> <results_dir>
#   samples_dir must contain the .apk files (never committed to git).
set -e
SAMPLES="${1:-samples}"
RESULTS="${2:-results}"
HERE="$(cd "$(dirname "$0")" && pwd)"
for apk in "$SAMPLES"/*.apk; do
    name=$(basename "$apk" .apk)
    echo "=== analysing $name ==="
    python3 "$HERE/apkstatic.py" all "$apk" -o "$RESULTS/$name"
done
echo "done -> $RESULTS"
