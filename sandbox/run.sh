#!/bin/bash
# Build the sandbox image from this checkout and run every scenario in a fresh container.
# Results land in sandbox/out/ (report.md, junit.xml, every service's log).
#
#   sandbox/run.sh                 everything
#   sandbox/run.sh -x              stop at the first failure (extra arguments go to pytest)
#
# The scenarios build on each other (pairing and the import come first), so
# selecting later ones alone with -k does not work.
#
# Needs Docker (Docker Desktop on a Mac works; the image is Linux either way).
set -euo pipefail
cd "$(dirname "$0")/.."
OUT="$PWD/sandbox/out"
rm -rf "$OUT" && mkdir -p "$OUT"
docker build -f sandbox/Dockerfile -t agent-auth-sandbox .
docker run --rm -v "$OUT:/out" agent-auth-sandbox "$@"
