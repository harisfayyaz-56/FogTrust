# Final report section: operations dashboard, evidence view, QA and integration (FR-7)

*Member 4. Evidence and integration details are recorded in `docs/dashboard-evidence-QA.md`, `docs/test-evidence/dashboard-FR-7.md`, and `docs/integration-notes.md`.*

## 1. What this part of FogTrust does
The broker's security mechanisms (enrollment, signed heartbeats, trust scoring, encrypted results, revocation, and hash-chained auditing) must be **observable, manageable under role-based access control, and verifiable without leaking secrets**. This slice covers:

- **Operations Dashboard (FR-7):** React 18 + TypeScript + Vite single-page application in `frontend/` communicating with Django REST Framework over `HttpOnly`, `SameSite=Strict` session cookies and rotating `X-CSRFToken` headers.
- **Explainable Evidence View:** Displays structured `Decision` records (`rules_fired`, pass/fail checks, latency, and non-secret evidence) for heartbeats, task assignments, result verification, and revocations.
- **Cross-FR Control Plane:** Surfaces Enrollment Tokens (`FR-1`), Edge Nodes & Two-Factor Revocation (`FR-1`/`FR-6`), Task Queue with client `Idempotency-Key` (`FR-3`/`FR-5`), Trust Policy versioning with mandatory `change_reason` (`FR-4`), User Management, and Audit Hash-Chain verification (`FR-7`).
- **Sanitized Reporting & QA:** Generates JSON/CSV compliance exports stripped of sensitive fields (`frontend/src/services/report.ts`) and verifies presentation/security guardrails (`frontend/src/services/report.test.ts`, `tests/e2e/dashboard.test.mjs`).

## 2. Design decisions and why

| Decision | Alternative | Why this one |
|---|---|---|
| **Server-driven RBAC via `/api/v1/auth/me/`** | Hardcoded client-only role checks | Hiding UI tabs improves usability, while every sensitive action remains enforced on the backend (`403 PERMISSION_DENIED`) |
| **Same-origin Vite proxy (`/api` → `127.0.0.1:8000`) with `changeOrigin: false`** | Cross-origin requests with custom headers | Preserves `Host` and `Origin` alignment for Django CSRF validation with `HttpOnly`, `SameSite=Strict` cookies |
| **Dedicated offline Demo Data Mode** | Silently falling back to mock fixtures on API errors | Real-mode failures surface explicit, safe error messages and never mix fixture data into a live authenticated session |
| **Client-side recursive field sanitization (`report.ts`)** | Exporting raw API payloads | Recursively removes sensitive keys (public keys, fingerprints, token hashes, signatures, ciphertexts, passwords, IPs) and redacts secret-shaped values before JSON/CSV download |
| **Explicit 401/403/409/422 error mapping (`api.ts`)** | Showing raw backend stack/JSON errors | Translates codes such as `PERMISSION_DENIED`, `DUPLICATE_SUBMISSION`, and `RESULT_INTEGRITY_FAILED` into clear operator feedback |

## 3. How it fits the required architecture
Operator / Admin / Viewer Browser (`frontend/`, `HttpOnly` session cookie + `X-CSRFToken`) → **Vite Dev Proxy / Same-Origin Gate** → **Django REST Framework API (`/api/v1/`)** (`accounts`, `nodes`, `audit`, `tasks`, `trust`, `heartbeats`, `results`) → **Security Engines & SQLite Append-Only Ledger**.  
Trust boundaries are documented in `docs/dashboard-evidence-QA.md`, and API/integration alignment is tracked in `docs/integration-notes.md`.

## 4. Verification summary

| Check | Scope | Result |
|---|---|---|
| `cd frontend && npm test` (`vitest run`) | `src/services/report.test.ts` (key stripping, secret redaction, CSV escaping, JSON/CSV serialization) | 6 passed, 0 failed |
| `cd frontend && npm run build` (`tsc && vite build`) | TypeScript type-checking and Vite production bundle | Passed |
| Live integration smoke checks | Login per role, real nodes, audit log & verify, `403` enforcement, session expiry, demo mode toggle | Recorded in `docs/integration-notes.md` |
