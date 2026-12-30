#!/bin/sh
set -e
cd "$(dirname "$0")"
export APP_ENV="${APP_ENV:-development}"
export TRIPWIRE_ALLOW_UNSAFE_SIMULATION="${TRIPWIRE_ALLOW_UNSAFE_SIMULATION:-true}"
export TRIPWIRE_DB_PATH="${TRIPWIRE_DB_PATH:-$PWD/tripwire.db}"
[ -d .venv ] || python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
exec uvicorn app:app --host 127.0.0.1 --port 8000
