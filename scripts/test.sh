#!/usr/bin/env bash
# Run the C++ core tests and the HTTP API end-to-end tests.
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ ! -x build/keybox_tests || ! -x build/keybox ]]; then
  echo "missing build outputs; run ./scripts/build.sh first" >&2
  exit 1
fi

echo "==> Running C++ core tests"
ctest --test-dir build --output-on-failure

echo "==> Running HTTP API end-to-end tests"
node tests/e2e_api.mjs
