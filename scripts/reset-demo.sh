#!/usr/bin/env bash
# Reset the demo environment via the running API.
#   scripts/reset-demo.sh         -> environment reset (assets, telemetry, sandbox golden state); keeps mission history
#   scripts/reset-demo.sh --full  -> also wipes missions, evidence, audit and generated-agent registry
set -euo pipefail
FULL=false; [ "${1:-}" = "--full" ] && FULL=true
curl -sf -X POST "http://127.0.0.1:8000/api/demo/reset?full=$FULL" && echo && echo "Reset done (full=$FULL)."
