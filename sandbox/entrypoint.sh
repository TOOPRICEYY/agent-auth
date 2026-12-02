#!/bin/bash
# Runs inside the sandbox container: every scenario, in order, then a report.
#   extra arguments go to pytest, e.g.  -x
set -uo pipefail
mkdir -p "${SANDBOX_OUT:=/out}"
cd /src
python -m pytest sandbox -p no:cacheprovider -rA --junitxml="$SANDBOX_OUT/junit.xml" "$@" 2>&1 | tee "$SANDBOX_OUT/pytest.log"
status=${PIPESTATUS[0]}
python sandbox/report.py "$SANDBOX_OUT" || true
# The broker's logs are copied with its own 0600 mode; the host side (CI's
# artifact upload, a person reading out/) runs as another user.
chmod -R a+rX "$SANDBOX_OUT" || true
exit "$status"
