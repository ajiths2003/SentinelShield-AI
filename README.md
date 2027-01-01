# SentinelShield AI (Phase 4)

Needs Python 3.12+ and Node.js 22.12+ (or Docker Compose for PostgreSQL, Redis, and Nginx). Run in PowerShell from this folder.

    Copy-Item .env.example .env
    notepad .env    # set ADMIN_PASSWORD (12+ chars) and JWT_SECRET (32+ chars)

Terminal 1 (local dev uses SQLite + in-memory stores automatically when `DATABASE_URL` / `REDIS_URL` are unset):

    cd backend
    py -m venv .venv
    .\.venv\Scripts\python -m pip install -r requirements.txt
    .\.venv\Scripts\python -m pytest -v
    .\.venv\Scripts\python -m uvicorn app.main:app --reload --port 8000

Terminal 2:

    cd frontend
    npm install
    npm run dev

Open http://localhost:5173. API docs: http://127.0.0.1:8000/docs

### Docker Compose (PostgreSQL + Redis + FastAPI + Nginx)

Set `POSTGRES_PASSWORD`, `ADMIN_PASSWORD`, and `JWT_SECRET` in `.env`, then:

    docker compose --env-file .env -f deployment/docker-compose.yml up --build

Open http://localhost:8080.

## Architecture (target)
Nginx -> FastAPI -> monitoring -> features -> detection -> mitigation -> PostgreSQL/Redis -> React dashboard.
Large volumetric network-layer DDoS needs upstream or cloud-provider protection.

## API so far
- GET /api/health (public)
- POST /api/auth/login (5 failures per minute per client; scrypt-hashed DB users)
- POST /api/auth/logout (admin token; revokes current token `jti`)
- GET /api/auth/me (admin token)
- GET /api/system/health (admin token; CPU, memory, RPS, error rate, backend stores, block/alert counts)
- GET /api/traffic/live (admin token; rolling 60s series, top IPs, top paths, entropy, recent requests)
- GET /api/traffic/snapshots (admin token; historical snapshots auto-saved every 30s)
- POST /api/traffic/snapshot (admin token; persist current 60s window snapshot)
- POST /api/traffic/simulate (admin token; inject synthetic normal/burst/flood traffic tagged SIM)
- GET /api/detection/status (admin token; live DoS/DDoS findings + explainable AI anomaly score)
- POST /api/detection/run (admin token; runs detection cycle, creates deduplicated alerts/incidents, optional auto-block)
- GET /api/alerts & PATCH /api/alerts/{alert_id} (admin token; filter and acknowledge/resolve alerts)
- GET/POST /api/incidents & PATCH /api/incidents/{incident_id} (admin token; manage incident lifecycle)
- GET/PUT /api/settings (admin token; persisted detection thresholds and auto-mitigation toggle)
- GET/POST /api/mitigation/blocked-ips (admin token; audited, IP/CIDR validated)
- DELETE /api/mitigation/blocked-ips/{block_id} (admin token; audited)
- GET /api/audit-logs (admin token)
