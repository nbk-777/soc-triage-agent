#!/usr/bin/env bash
# Start the SOC Triage Agent scaffold (prep build, no agent logic yet).
set -e
cd "$(dirname "$0")/backend"
if [ ! -d .venv ]; then
  python3 -m venv .venv
  .venv/bin/pip install -q -r requirements.txt
fi
exec .venv/bin/uvicorn app:app --port 8000
