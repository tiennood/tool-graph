#!/usr/bin/env bash
# Pipe Falco or Tetragon JSONL events directly into toolgraph-sec /v1/edr/event
# Example: tetra getevents -o json | TOOLGRAPH_TOKEN=<token> ./integrations/falco_tetragon_forwarder.sh
set -euo pipefail
URL="${TOOLGRAPH_URL:-http://127.0.0.1:8765}/v1/edr/event"
TOKEN="${TOOLGRAPH_TOKEN:?Set TOOLGRAPH_TOKEN}"

while IFS= read -r line; do
  [ -z "$line" ] && continue
  curl -sS -X POST "$URL" \
    -H "Content-Type: application/json" \
    -H "Authorization: Bearer $TOKEN" \
    --data-binary "$line" || true
  echo ""
done
