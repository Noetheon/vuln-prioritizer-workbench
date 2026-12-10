#!/usr/bin/env bash
set -euo pipefail

# Complete local / VPS pre-push CI verification suite for Vuln Prioritizer Workbench.
# Runs backend lint/type/tests/coverage, frontend lint/type/unit coverage, OpenAPI drift,
# runtime asset sync checks, docs hygiene, pin audits, pre-commit, and wheel smoke tests.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

export PATH="$HOME/.local/node/bin:$HOME/.local/bin:$PATH"
PYTHON_BIN="${PYTHON:-$ROOT_DIR/.venv/bin/python}"

if [[ ! -x "$PYTHON_BIN" ]]; then
  echo "Python interpreter not found at $PYTHON_BIN (set PYTHON=/path/to/python)." >&2
  exit 1
fi

echo "==> [1/7] Frontend lint, types, unit coverage, runtime assets & OpenAPI drift"
make PYTHON="$PYTHON_BIN" frontend-lint
make PYTHON="$PYTHON_BIN" frontend-test-types
make PYTHON="$PYTHON_BIN" frontend-test-unit-coverage
make PYTHON="$PYTHON_BIN" runtime-assets-check
make PYTHON="$PYTHON_BIN" api-client-drift-check

echo "==> [2/7] Docs & release evidence hygiene"
make PYTHON="$PYTHON_BIN" docs-check

echo "==> [3/7] Pin & lock-export integrity checks"
"$PYTHON_BIN" scripts/check_github_action_pins.py
"$PYTHON_BIN" scripts/check_pre_commit_pins.py
"$PYTHON_BIN" scripts/check_python_lock_exports.py

echo "==> [4/7] Backend ruff, mypy & full pytest suite with coverage"
make PYTHON="$PYTHON_BIN" check

echo "==> [5/7] Packaging & wheel smoke test"
make PYTHON="$PYTHON_BIN" package-check

echo "==> [6/7] Pre-commit hooks"
"$PYTHON_BIN" -m pre_commit run --all-files

echo "==> [7/7] VPS CI suite passed!"
