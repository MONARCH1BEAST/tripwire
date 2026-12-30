# Tripwire
Intercepts a simulated email agent's tool calls, decides allow / block / ask human, and records why.
See [HOW_TO_RUN.md](HOW_TO_RUN.md) for local usage and production deployment.

The agent is a rule-based simulation, not a general-purpose LLM agent. The firewall is a demonstration control, not a security boundary for real tools or data. It combines a regex inspector, optional Anthropic judge, offline heuristic fallback, and YAML permissions.

Production mode requires HTTP Basic credentials and never accepts a client request to disable the firewall. The included Render blueprint serves the frontend and API together and mounts SQLite on a persistent disk. Pending approvals are in memory and reset on process restart; use a single worker. When `ANTHROPIC_API_KEY` is configured, custom message content may be sent to Anthropic for classification.

The benchmark is a templated in-house set measuring offline content detection only. The project has no WebSocket interface or separate frontend build system.

TRIPWIRE_AUTH_USERNAME=operator
TRIPWIRE_AUTH_PASSWORD=rudraksh-nikunj@26