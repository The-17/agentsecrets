#!/usr/bin/env bash
# Rerunnable cloud invariant gates. No secret values are read or printed.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

export PATH="/usr/lib/go/bin:/usr/bin:$HOME/tools/node/bin:$PATH"

# The platform wheel needs hatchling. Use the repo venv when present, and let
# an operator point PYTHON_BIN at one when running from a worktree.
if [ -z "${PYTHON_BIN:-}" ] && [ -x "$ROOT/env/bin/python" ]; then
  PYTHON_BIN="$ROOT/env/bin/python"
fi
export PYTHON_BIN="${PYTHON_BIN:-python3}"

echo "[invariant] gateway classification and token binding"
go test ./pkg/gateway/ -count=1 -run 'TestResolveError|TestTokenFromEnv|TestUnknownPlanDoesNotBlock'

echo "[invariant] adversarial no-downgrade gates"
go test -tags adversarial ./pkg/gateway/ ./pkg/api/ ./pkg/conformance/ -count=1

echo "[invariant] sealed env delivery"
go test ./pkg/api/ -count=1 -run 'TestFetchWorkloadEnvSealed|TestSealedEnv'

echo "[invariant] python SDK settings and transport behavior"
(
  cd integrations/plugin/python
  "$PYTHON_BIN" -m unittest discover -s tests
)

echo "[invariant] zero-config container surface"
bash scripts/verify-cloud-env.sh

echo "[invariant] PASSED"
