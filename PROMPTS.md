# AI Usage & Engineering Review Log (`PROMPTS.md`)

This log tracks how AI was used while building **TrustVault**, including architectural corrections, security edge cases caught during review, and manual verifications.

---

## Log Entry 1 — Initial Stack & Auth Architecture
- **Goal**: Choose a stack and session model that makes server-side authorization easy to reason about and impossible to bypass via stale client tokens.
- **Decision / Correction**:
  - Chose **FastAPI + SQLAlchemy 2.0 + Alembic + React/Vite** with **opaque server-side session tokens** stored as SHA-256 hashes in a `sessions` table and delivered via `HttpOnly`, `SameSite=Lax` cookies.
  - Avoided stateless JWTs in `localStorage` because revoking a compromised session or logging out would otherwise leave the JWT valid until expiry unless a separate blocklist is checked anyway.

## Log Entry 2 — Catching the Trigger vs. Post-Insert Hash Update Conflict (`audit_logs`)
- **Initial Pitfall**: If an audit service inserts an `audit_logs` row first to obtain the database-generated `seq` integer and then runs an `UPDATE` to write `entry_hash` including `seq`, the database-level `BEFORE UPDATE` immutability trigger rejects the insert flow itself.
- **Fix Applied**:
  - Generated a UUIDv4 `entry_id` before `INSERT`, computed the HMAC-SHA256 `entry_hash` over `(prev_hash, id, actor_id, actor_email, action, document_id, document_title, target_user_id, target_email, permission, details, created_at_iso)`, and inserted the complete immutable row in a single `INSERT` statement.
  - Added `pg_advisory_xact_lock` on PostgreSQL and a process `threading.Lock` on SQLite so concurrent writes cannot read the same `prev_hash` and fork the chain.
  - Stored canonical `created_at_iso` alongside `created_at` so SQLite vs. PostgreSQL datetime precision differences never break hash verification.

## Log Entry 3 — Preserving Audit History When Documents Are Deleted
- **Initial Pitfall**: Putting `ON DELETE CASCADE` on `audit_logs.document_id` (or hard-deleting the `documents` row) would erase the audit trail of who uploaded, shared, or downloaded a file once the owner deletes it — violating G5 ("no gaps").
- **Fix Applied**:
  - Kept `audit_logs.document_id` free of cascading foreign keys and stored a `document_title` snapshot on every audit row.
  - Implemented document deletion (`DELETE /api/documents/{id}`) as: set `deleted_at`, immediately mark all active shares `revoked_at`, delete the `document_blobs` binary payload, and append a `delete` audit entry. Sensitive file bytes are gone immediately while the audit log stays intact.

## Log Entry 4 — Preventing Stored XSS & Duplicate `view` Audit Entries
- **Initial Pitfall**:
  1. Serving an uploaded `.html` or `.svg` file directly with its original `Content-Type` on `/api/documents/{id}/view` allows script execution in the victim's origin.
  2. Fetching document metadata and then fetching file bytes could accidentally write two `view` audit entries (or browser range requests on PDFs could log multiple `view` entries).
- **Fix Applied**:
  - `safe_inline_media_type()` downgrades active types (`text/html`, `image/svg+xml`, XML, JS) to `text/plain; charset=utf-8` on `/view`, paired with `Content-Security-Policy: default-src 'none'; sandbox` and `X-Content-Type-Options: nosniff`.
  - Separated metadata (`GET /api/documents/{id}`, no `view` log) from content viewing (`GET /api/documents/{id}/view`, exactly 1 `view` log), and fetched the preview blob once via `fetch` in the React viewer before creating an `ObjectURL`.

## Log Entry 5 — Ephemeral Filesystems in Public PaaS Deployments
- **Initial Pitfall**: Writing uploaded files to a local `./uploads/` directory fails on platforms like Render/Railway free tiers where the container filesystem resets on redeploy/sleep, causing metadata rows in PostgreSQL to point to missing files.
- **Fix Applied**:
  - Stored file payloads in a dedicated `document_blobs` table in the relational database (separate from `documents` metadata so listing views stay lightweight).

## Log Entry 6 — Bugs Caught During Live Manual Browser Testing
- **Issue 1 (`Audit Trail` `login` filter returned empty for non-admin users)**:
  - *What went wrong*: `GET /api/audit-logs` filtered non-admin users strictly with `AuditLog.document_id.in_(owned_doc_ids)`. Because `signup`, `login`, and `logout` entries have `document_id = NULL`, selecting `login` in the dropdown showed *"No audit entries recorded yet for your documents."*
  - *Fix*: Updated the query in `backend/app/routers/audit.py` to include `(AuditLog.actor_id == current_user.id) & (AuditLog.document_id.is_(None))` alongside owned-document events, and added regression assertions in `test_audit_integrity.py` verifying a user sees their own login events without leaking other users' logins.
- **Issue 2 (Share error banner hidden behind modal backdrop)**:
  - *What went wrong*: Submitting an unregistered colleague email inside the **Share Access** modal wrote the `404` message (`"No registered user found with that email"`) to `bannerError` behind the modal backdrop instead of inside the modal.
  - *Fix*: Added `shareModalError` state inside the Share modal in `frontend/src/App.tsx` and cleared stale page banners when switching navigation tabs.
- **Issue 3 (Stale share-link banner remained visible after clicking Revoke)**:
  - *What went wrong*: Revoking a share cleared it from `Active Shares (0)`, but `lastShareToken` was not cleared and still rendered the green "share link created" alert using the live `sharePermission` dropdown value.
  - *Fix*: Stored `{ token, permission }` in `lastShareInfo` and cleared it in `handleRevokeShare`.
- **Issue 4 (Stale dashboard after session logout in another tab)**:
  - *What went wrong*: When a user logged out in one tab, another open tab kept the previous React state and showed `"Authentication required"` on the dashboard instead of returning to the sign-in screen.
  - *Fix*: Added a global `401` handler in `frontend/src/api.ts` and a window `focus` session sync in `frontend/src/App.tsx` so revoked/changed sessions cleanly reset back to the Sign In screen.

## Log Entry 7 — Catching Reverse-Proxy HTTPS Origin Mismatch Before Render Deployment
- **Initial Pitfall**: `verify_same_origin()` compared `Origin` (`https://trustvault-rtd3.onrender.com`) against `request.url.scheme` (`http`) because Render terminates TLS at its reverse proxy, which would reject all `POST`/`DELETE` requests with `403` in production. Also, `alembic/env.py` needed `%` escaping for connection strings and `render.yaml` needed Python `3.11.9` pinned for prebuilt binary wheels.
- **Fix Applied**:
  - Updated `verify_same_origin()` in `backend/app/services/auth.py` to honor `X-Forwarded-Proto` and `X-Forwarded-Host`, added `--proxy-headers --forwarded-allow-ips='*'` to `render.yaml` and `Procfile`, and added a regression test in `backend/tests/test_auth.py`.
  - Verified live end-to-end against `https://trustvault-rtd3.onrender.com` with PostgreSQL (`G1`–`G5` and hash-chain verification passing).
