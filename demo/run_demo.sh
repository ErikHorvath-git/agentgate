#!/usr/bin/env bash
# Runs the agentgate demo (see demo/run_demo.py). Uses the project's virtualenv when there is one.
set -euo pipefail
cd "$(dirname "$0")/.."
if [ -x .venv/bin/python ]; then PYTHON=.venv/bin/python; else PYTHON=${PYTHON:-python3}; fi
exec "$PYTHON" demo/run_demo.py "$@"
