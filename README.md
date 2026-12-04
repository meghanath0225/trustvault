# TrustVault

**TrustVault** is a secure confidential document-sharing web application built with **FastAPI**, **SQLAlchemy 2.0 + Alembic** (PostgreSQL in production, SQLite for local dev & tests), and **React + TypeScript (Vite)**.

Every authorization check is enforced on the server, revocations take effect immediately across all direct IDs and share tokens, and every security-relevant event is recorded in a database-enforced, HMAC-SHA256 hash-chained append-only audit trail.

- **Live Deployment**: https://trustvault-rtd3.onrender.com
- **Health Check**: https://trustvault-rtd3.onrender.com/api/health

---

## Core Guarantees

- **G1 — No unauthorized access**: Documents are private by default with UUIDv4 IDs. Unauthenticated requests return `401`; unauthorized authenticated requests return `403` (or `404` for unknown IDs). Share tokens are bound to the granted user account.
- **G2 — Immediate revocation**: Revoking a share sets `revoked_at` in the database and invalidates direct access, `/api/documents/shared`, and `/api/shares/{token}/*` endpoints immediately. Responses include `Cache-Control: no-store`.
- **G3 — Server-enforced permission levels**: `view` permits inline preview only; attempting `/download` returns `403`. Only `owner` or `admin` can manage sharing.
- **G4 — Owner-only management**: Only the document owner (or an `admin`) can list shares, grant/revoke access, delete the document, or read its audit trail.
- **G5 — Tamper-evident append-only audit trail**: Every `signup`, `login`, `login_failed`, `logout`, `upload`, `share`, `revoke`, `view`, `download`, `delete`, and `access_denied` writes one entry inside the DB transaction. Database triggers block `UPDATE` and `DELETE` on `audit_logs`, and `GET /api/audit-logs/verify` validates the full HMAC-SHA256 hash chain.

---

## Project Structure

```text
trustvault/
├── backend/
│   ├── alembic/                # Database migrations + SQLite/Postgres triggers
│   ├── app/
│   │   ├── routers/            # auth.py, documents.py, audit.py
│   │   ├── services/           # auth.py, authz.py, audit.py, documents.py
│   │   ├── config.py
│   │   ├── database.py
│   │   ├── main.py             # FastAPI app + SPA static serving
│   │   ├── models.py
│   │   └── schemas.py
│   ├── tests/                  # Pytest security & functional test suite
│   └── requirements.txt
├── frontend/                   # React + Vite + TypeScript UI
├── THREATS.md                  # Threat model & test mapping
├── PROMPTS.md                  # AI engineering review log
├── render.yaml                 # Render blueprint (Web + Postgres)
├── Procfile
└── .env.example
```

---

## Local Setup & Running

### 1. Backend Setup
```bash
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# macOS/Linux:
# source .venv/bin/activate

pip install -r backend/requirements.txt
cp .env.example .env
```

Run database migrations:
```bash
cd backend
alembic upgrade head
```

Start the FastAPI server:
```bash
uvicorn app.main:app --reload --port 8000
```

### 2. Frontend Setup
In a second terminal:
```bash
cd frontend
npm install
npm run dev
```
Open `http://localhost:5173` (Vite proxies `/api/*` to `http://127.0.0.1:8000`).

To serve the production build directly from FastAPI on `http://localhost:8000`:
```bash
cd frontend
npm run build
cd ../backend
uvicorn app.main:app --port 8000
```

---

## Running Tests

Tests run against fresh temporary SQLite databases migrated via Alembic (`001_initial`), verifying real database constraints, partial unique indexes, and immutability triggers:

```bash
cd backend
pytest -v
```

---

## Production Deployment (Render / Railway / Fly)

1. Provision a PostgreSQL database and set `DATABASE_URL`.
2. Set production environment variables:
   - `ENVIRONMENT=production`
   - `COOKIE_SECURE=true` (when served over HTTPS)
   - `AUDIT_SIGNING_SECRET=<long-random-hex-secret>`
   - Optionally `ADMIN_SEED_EMAIL` and `ADMIN_SEED_PASSWORD` to bootstrap an admin user on first startup.
3. Build command:
   ```bash
   cd frontend && npm ci && npm run build && cd ../backend && pip install -r requirements.txt
   ```
4. Start command (runs Alembic migrations before starting Uvicorn):
   ```bash
   cd backend && alembic upgrade head && uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}
   ```
   A ready-to-use `render.yaml` and `Procfile` are included in the repository root.
