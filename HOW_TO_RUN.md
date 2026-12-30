## Local development

Windows: double-click `start.bat`. macOS/Linux: `./start.sh`. Needs Python 3.9+.
Open http://localhost:8000. The local scripts enable the deliberately unsafe simulation for the Break My Agent demo; do not bind this development configuration to a public interface. Stop with Ctrl+C. Run tests with `pytest -q`.

The API is unauthenticated only in `APP_ENV=development` or `test`. In other environments set both `TRIPWIRE_AUTH_USERNAME` and `TRIPWIRE_AUTH_PASSWORD`. The environment variables in `.env.example` are documentation only and are not loaded automatically.

## Render deployment

The app serves its own frontend and API, so deploy it as one Render web service rather than splitting the frontend onto Vercel. The checked-in `render.yaml` configures one Python web worker, HTTP Basic authentication, disabled unsafe simulation, a health check, and a 1 GB persistent disk for SQLite.

1. Push this repository to a Git provider and create a Render Blueprint from it.
2. Keep the generated `TRIPWIRE_AUTH_PASSWORD` secret in Render; retrieve it through Render's dashboard and do not commit it.
3. Optionally add `ANTHROPIC_API_KEY` in Render if genuine LLM judging is desired. Without it, the app uses the offline heuristic.
4. Deploy the Blueprint. Render will provide the public HTTPS service URL; visit it and authenticate with username `operator` and the generated password.
5. Verify `/healthz` returns `{"status":"ok"}`. This endpoint intentionally exposes no application data and is not Basic-auth protected for Render health checks.

SQLite is stored at `/var/data/tripwire.db` on the persistent disk. Keep the single worker because run approvals remain in process memory and are not durable across restarts. There is no separate frontend build or WebSocket service.

## Production environment variables

Required: `APP_ENV=production`, `TRIPWIRE_AUTH_USERNAME`, `TRIPWIRE_AUTH_PASSWORD`, `TRIPWIRE_ALLOW_UNSAFE_SIMULATION=false`, and `TRIPWIRE_DB_PATH` pointing to persistent storage. Optional: `ANTHROPIC_API_KEY` and `JUDGE_MODEL`. Production startup fails if authentication is missing or unsafe simulation is enabled.

Run backend tests with `pytest -q`.
