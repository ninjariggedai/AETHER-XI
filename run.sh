#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

BINARY="$ROOT/aether_xi"
if [[ "${AETHER_SKIP_BUILD:-0}" != "1" ]]; then
  command -v cc >/dev/null || { echo "A C11 compiler is required (cc)." >&2; exit 1; }
  command -v pkg-config >/dev/null || { echo "pkg-config is required." >&2; exit 1; }
  pkg-config --exists libsodium || { echo "libsodium development files are required." >&2; exit 1; }
  cc -O2 -std=c11 -Wall -Wextra -pthread src/aether_xi_control.c -o "$BINARY" $(pkg-config --cflags --libs libsodium) -pthread
fi

NODE_PORT="${AETHER_NODE_PORT:-8765}"
exec python3 src/aether_control.py "$BINARY" "$NODE_PORT" "$@"
