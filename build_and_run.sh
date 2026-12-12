#!/bin/bash
# Builds the observer and the workloads, then runs every scenario with run.sh.
#
# Usage: ./build_and_run.sh
#
# New output goes to results/ (run.sh overwrites it on every run).
# The results submitted with the report are kept in final-results/,
# which this script never touches.

set -euo pipefail
cd "$(dirname "$0")"

bazel build //...

# Ask for the sudo password once, before the runs start.
sudo -v

for w in market-data cpu-intensive io-intensive; do
	for i in shm unix net; do
		for r in consumer producer; do
			echo "=== $w / $i / $r ==="
			./run.sh "$w" "$i" "$r"
		done
	done
done

echo "Done. New results are in results/; submitted results are in final-results/."
