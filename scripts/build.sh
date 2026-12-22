#!/usr/bin/env bash
# Build the React UI first, then configure and build the C++ app with the UI embedded.
set -euo pipefail
cd "$(dirname "$0")/.."

if ! command -v node >/dev/null 2>&1; then
  echo "node is required to build the web UI" >&2
  exit 1
fi

echo "==> Building web UI"
(
  cd web
  if [ -f package-lock.json ]; then npm ci --no-audit --no-fund; else npm install --no-audit --no-fund; fi
  npm run build
)

echo "==> Building C++ backend"
GENERATOR_ARGS=()
if command -v ninja >/dev/null 2>&1; then
  GENERATOR_ARGS=(-G Ninja)
fi
cmake -S . -B build "${GENERATOR_ARGS[@]}" -DCMAKE_BUILD_TYPE=Release "$@"
cmake --build build

if [ -x build/keymaker_tests ]; then
  echo "==> Running C++ tests"
  ctest --test-dir build --output-on-failure
fi

echo
echo "Built: $(pwd)/build/keymaker"
echo "Run:   ./build/keymaker            (desktop window)"
echo "       ./build/keymaker --no-gui   (local server only, open the printed URL in a browser)"
