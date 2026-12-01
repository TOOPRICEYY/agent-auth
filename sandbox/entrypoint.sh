#!/bin/bash
# Runs inside the sandbox container: every scenario, in order, then a report.
#   extra arguments go to pytest, e.g.  -k extension   or   -x
set -uo pipefail
mkdir -p "${SANDBOX_OUT:=/out}"
cd /src
python -m pytest sandbox -p no:cacheprovider -rA --junitxml="$SANDBOX_OUT/junit.xml" "$@" 2>&1 | tee "$SANDBOX_OUT/pytest.log"
status=${PIPESTATUS[0]}
python sandbox/report.py "$SANDBOX_OUT" || true
exit "$status"
