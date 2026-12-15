#!/usr/bin/env bash
# One-time setup on macOS / Linux:  ./setup.sh
set -euo pipefail
python3 -m venv .venv
./.venv/bin/python -m pip install --upgrade pip
./.venv/bin/python -m pip install -r requirements.txt
[ -f .env ] || { cp .env.example .env; echo "Created .env - fill in ANTHROPIC_API_KEY"; }
./.venv/bin/python scripts/seed.py
echo "Setup complete. Next: ./run_api.sh (terminal 1) and ./run_ui.sh (terminal 2)"
