#!/usr/bin/env bash
# Publish dist/ to here.now. Requires ~/.herenow/credentials (or $HERENOW_API_KEY).
set -euo pipefail
cd "$(dirname "$0")/.."

PUBLISH="${HERENOW_PUBLISH:-/home/ubuntu/.hermes/skills/productivity/here-now/scripts/publish.sh}"
SLUG="${1:-bloodwork}"

bash "$PUBLISH" dist --slug "$SLUG" --client hermes --title "Bloodwork — local analysis lab" \
  --description "Browser-side access log, fail2ban, certificate and CSV analysis. WebAssembly, no backend."
