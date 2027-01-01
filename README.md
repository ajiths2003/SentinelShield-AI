<div align="center">

# SentinelShield AI

### Real-time DDoS monitoring, detection, and mitigation

[![Python](https://img.shields.io/badge/Python-3.12+-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.170-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![React](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black)](https://react.dev/)
[![Vite](https://img.shields.io/badge/Vite-8-646CFF?logo=vite&logoColor=white)](https://vite.dev/)
[![License](https://img.shields.io/badge/License-TBD-lightgrey)](#license)

**SentinelShield AI** turns live network telemetry into actionable security intelligence through explainable detection, automated response controls, and a responsive SOC dashboard.

</div>

---

## Overview

SentinelShield AI provides a security operations workflow for inspecting HTTP traffic, detecting suspicious patterns, and responding through an optional Nginx enforcement gateway. Statistical anomaly scoring and learned model predictions are separate results.

```text
Client Traffic
                  |
                  v
Nginx Gateway (Docker deployment)
      | per-IP request limits
      | private auth_request for IP/CIDR blocklist
      v
FastAPI API  <----->  React SOC Dashboard
      |
      +-- telemetry: Redis rolling counters + bounded local request details
      +-- detector: deterministic rules + statistical score + optional sklearn model
      +-- auth: scrypt passwords + JWT jti revocation in Redis
      +-- persistence: SQLite locally, PostgreSQL in Docker
      +-- response: alerts, incidents, audited blocklist entries
```

## Features

| Area | Capabilities |
| --- | --- |
| Live monitoring | 60-second traffic windows, RPS, unique IPs, latency, error rate, path entropy |
| Detection | DoS/DDoS rules, a clearly labeled weighted statistical score, and an optional persisted Scikit-learn Isolation Forest prediction |
| Heavy attack alarm | Critical red alert, screen frame, browser-tab warning, synthesized siren, mute and snooze |
| Alert management | Severity, acknowledgement, resolution, filtering, cooldown deduplication |
| Incident response | Incident creation, status lifecycle, summaries, and resolution tracking |
| Mitigation | Authenticated IP/CIDR allow/deny management, expiry, unblocking, audit trail, and explicit gateway enforcement status |
| Security | HS256 JWT authentication, Redis `jti` revocation, scrypt password hashing, login and Nginx rate limiting |
| Operations | Redis rolling-window counters, synthetic-traffic labels, traffic snapshots, audit logs, CPU and memory monitoring |

## Technology

### Frontend

- React 19
- Vite 8
- Tailwind CSS 4
- Lucide React
- Web Audio API

### Backend

- Python 3.12+
- FastAPI
- SQLAlchemy 2
- Pydantic Settings
- PyJWT
- SQLite or PostgreSQL
- Redis or in-memory stores
- Scikit-learn Isolation Forest and joblib model persistence

## Detection Models

The dashboard reports three distinct items:

- **Rules** are deterministic DoS/DDoS threshold findings.
- **Statistical score** is the existing weighted baseline deviation score. The checked-in `baseline_stats.json` is a representative synthetic statistical reference, not a trained ML model or evaluation result.
- **Isolation Forest** is a real learned model. It remains `unavailable` until trained from operator-supplied traffic windows; the API reports the model status and the loaded model's prediction separately from the statistical score.

Training and evaluation use CSV files you supply. Training data should contain measured normal traffic windows with these columns:

```text
requests_per_sec,unique_ips,error_rate,avg_latency_ms,path_entropy
```

Evaluation requires a separate labeled holdout CSV with those same features and `is_anomaly` (`0` for normal, `1` for anomalous). Evaluation prints sample/confusion counts, precision, recall, and F1 computed from those labels. It does not invent metrics or report accuracy. Do not evaluate on the same samples used for training.

Train and evaluate from the repository root in PowerShell:

```powershell
Set-Location .\SentinelShield-AI
backend\.venv\Scripts\python.exe ml-engine\training\train_isolation_forest.py datasets\measured_normal.csv
backend\.venv\Scripts\python.exe ml-engine\evaluation\evaluate_isolation_forest.py datasets\labeled_holdout.csv
```

The fitted preprocessing pipeline and Isolation Forest are persisted under `ml-engine/saved_models/`. Generated model files are ignored by Git; train using your authorized data in each environment. The evaluation script fails clearly if there is no trained model or labeled data.

## Project Structure

```text
SentinelShield-AI/
├── backend/
│   ├── app/
│   │   ├── api/
│   │   ├── core/
│   │   ├── database/
│   │   ├── detection/
│   │   ├── models/
│   │   ├── monitoring/
│   │   └── services/
│   └── tests/
├── frontend/src/
│   ├── components/
│   ├── pages/
│   ├── services/
│   └── utils/
├── ml-engine/
│   ├── saved_models/
│   └── training/
└── deployment/
```

## Quick Start

### Requirements

- Python 3.12+
- Node.js 22.12+
- npm
- Docker is optional

### 1. Configure environment

```powershell
Copy-Item .env.example .env
```

Set an administrator password of at least 12 characters and a JWT secret of at least 32 characters:

```dotenv
ADMIN_USERNAME=admin
ADMIN_PASSWORD=replace-with-a-secure-password
JWT_SECRET=replace-with-a-secret-at-least-32-characters
TOKEN_MINUTES=30
```

Do not commit `.env`. It is excluded by `.gitignore`. Gateway enforcement is not active in local Vite-to-FastAPI mode, so locally created blocklist entries are shown as pending rather than claimed as enforced.

### 2. Start the backend

```powershell
cd backend
py -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
.\.venv\Scripts\python -m pytest -v
.\.venv\Scripts\python -m uvicorn app.main:app --reload --port 8000
```

API documentation: http://127.0.0.1:8000/docs

### 3. Start the frontend

Open another terminal:

```powershell
cd frontend
npm install
npm run dev
```

Dashboard: http://127.0.0.1:5173

> Local development uses SQLite and memory-backed rate limiting and token stores when `DATABASE_URL` and `REDIS_URL` are unset.

## Docker Compose

To run PostgreSQL, Redis, FastAPI, and the enforcing Nginx gateway:

```powershell
Copy-Item .env.example .env
# Set POSTGRES_PASSWORD, ADMIN_PASSWORD, JWT_SECRET, and GATEWAY_SHARED_SECRET in .env
# GATEWAY_SHARED_SECRET must be at least 32 characters; keep it private.
# Optional per-client Nginx limits default to API_RATE_LIMIT=20 requests/second
# and EXPENSIVE_API_RATE_LIMIT=10 requests/minute.

docker compose --env-file .env -f deployment/docker-compose.yml up --build
```

Open http://localhost:8080. Nginx rate-limits general API traffic and applies a stricter limit to detection runs, traffic simulation, and manual snapshots. It also performs an internal, shared-secret-protected FastAPI check before forwarding requests. The backend is not published directly to the host. Trained model files in `ml-engine/saved_models/` are mounted read-only into the backend container; train before starting Compose if you want ML predictions there.

The default request zones are per client IP: 20 requests/second for the API and 10 requests/minute for the expensive endpoints, with bounded bursts. Nginx responds with HTTP 429 when limits are exceeded. Login also retains the backend's five-failure-per-minute limiter.

## Redis and Mitigation Behavior

- When configured, Redis stores time-bucketed traffic counts, errors, bytes, synthetic counts, and HyperLogLog distinct-IP summaries across backend workers. Recent request rows and top-path detail remain bounded in process memory.
- Redis counter or login-limit failures switch to process-local memory and report `memory_fallback`; this is degraded, per-process behavior, not shared enforcement.
- If Redis-backed JWT revocation state cannot be read, authenticated requests fail closed with HTTP 503 rather than silently accepting a potentially revoked token.
- In Docker, Nginx's internal auth subrequest checks IPv4/IPv6 addresses and CIDR ranges against unexpired database entries. Deleting a rule unblocks it immediately. Outside that configured gateway, database entries remain `pending_gateway` and do not count as blocked.
- The application observes HTTP traffic at its gateway; it is not a substitute for upstream network-layer DDoS scrubbing or provider protection.

## API Highlights

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `GET` | `/api/health` | Public health check |
| `POST` | `/api/auth/login` | Administrator login |
| `GET` | `/api/system/health` | CPU, memory, backend, and traffic health |
| `GET` | `/api/traffic/live` | Live rolling telemetry |
| `POST` | `/api/traffic/simulate` | Inject synthetic traffic |
| `GET` | `/api/detection/status` | Current rule and anomaly findings |
| `POST` | `/api/detection/run` | Run detection and create responses |
| `GET` / `PATCH` | `/api/alerts` | Alert filtering and lifecycle updates |
| `GET` / `POST` / `PATCH` | `/api/incidents` | Incident management |
| `GET` / `PUT` | `/api/settings` | Detection settings |
| `GET` / `POST` / `DELETE` | `/api/mitigation/blocked-ips` | IP/CIDR mitigation |
| `GET` | `/api/audit-logs` | Security activity audit trail |

`GET /api/gateway/check` is reserved for Nginx's internal subrequest and requires its shared secret; Nginx returns 404 for direct public access to that path.

## Testing

```powershell
cd backend
.\.venv\Scripts\python -m pytest -v

cd ..\frontend
npm run build

cd ..
.\backend\.venv\Scripts\python ml-engine\training\baseline_model.py
.\backend\.venv\Scripts\python -m compileall -q backend ml-engine
```

The baseline command regenerates only the representative statistical fallback data; it does not train or evaluate the Isolation Forest.

## Security Notes

- Use strong, unique secrets outside development.
- The application is an HTTP security telemetry demo, not a replacement for cloud or infrastructure DDoS protection.
- Large volumetric attacks require upstream provider controls such as CDN, firewall, scrubbing, or load-balancer mitigation.
- Store production secrets in a secret manager and use HTTPS behind a trusted reverse proxy.

## License

License details have not been specified yet.
