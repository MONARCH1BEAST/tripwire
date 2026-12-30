@echo off
cd /d %~dp0
if not defined APP_ENV set "APP_ENV=development"
if not defined TRIPWIRE_ALLOW_UNSAFE_SIMULATION set "TRIPWIRE_ALLOW_UNSAFE_SIMULATION=true"
if not defined TRIPWIRE_DB_PATH set "TRIPWIRE_DB_PATH=%~dp0tripwire.db"
if not exist .venv py -3 -m venv .venv
call .venv\Scripts\activate
pip install -r requirements.txt || exit /b 1
uvicorn app:app --host 127.0.0.1 --port 8000
