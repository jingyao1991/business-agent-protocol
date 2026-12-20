#!/usr/bin/env bash
# Demo: start the reference business server, run the agent client
# end-to-end, then run the conformance validator against it.
set -euo pipefail
cd "$(dirname "$0")"
PORT="${PORT:-8787}"
BASE="http://127.0.0.1:${PORT}"

PORT="$PORT" node src/server.ts &
SERVER_PID=$!
trap 'kill "$SERVER_PID" 2>/dev/null || true' EXIT

for _ in $(seq 1 50); do
  curl -sf "$BASE/health" >/dev/null && break
  sleep 0.1
done

echo "=== Agent client: discover -> quote -> approve -> execute -> receipt ==="
node src/client.ts "$BASE"
echo
echo "=== Conformance validator ==="
node ../../conformance/validate.mjs "$BASE" --require L4
echo
echo "Demo green: reference implementation passes L4 conformance."
