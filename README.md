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

SentinelShield AI provides a complete security operations workflow for detecting and responding to suspicious traffic patterns.

```text
Client Traffic
      |
      v
React SOC Dashboard  <----->  FastAPI Security API
                                     |
                          Monitoring + Detection
                                     |
                         Alerts + Incidents + Mitigation
                                     |
                         SQLite / PostgreSQL / Redis
```

## Features

| Area | Capabilities |
| --- | --- |
| Live monitoring | 60-second traffic windows, RPS, unique IPs, latency, error rate, path entropy |
| Detection | Rule-based DoS/DDoS signals plus weighted explainable anomaly scoring |
| Heavy attack alarm | Critical red alert, screen frame, browser-tab warning, synthetic siren, mute and snooze |
| Alert management | Severity, acknowledgement, resolution, filtering, cooldown deduplication |
| Incident response | Incident creation, status lifecycle, summaries, and resolution tracking |
| Mitigation | Audited IP/CIDR block and unblock operations with validation |
| Security | HS256 JWT authentication, `jti` revocation, scrypt password hashing, rate limiting |
| Operations | Traffic snapshots, audit logs, live settings, CPU and memory monitoring |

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

Do not commit `.env`. It is excluded by `.gitignore`.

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

To run PostgreSQL, Redis, FastAPI, and Nginx:

```powershell
Copy-Item .env.example .env
# Set POSTGRES_PASSWORD, ADMIN_PASSWORD, and JWT_SECRET in .env

docker compose --env-file .env -f deployment/docker-compose.yml up --build
```

Open http://localhost:8080.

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

## Security Notes

- Use strong, unique secrets outside development.
- The application is an HTTP security telemetry demo, not a replacement for cloud or infrastructure DDoS protection.
- Large volumetric attacks require upstream provider controls such as CDN, firewall, scrubbing, or load-balancer mitigation.
- Store production secrets in a secret manager and use HTTPS behind a trusted reverse proxy.

## License

License details have not been specified yet.
