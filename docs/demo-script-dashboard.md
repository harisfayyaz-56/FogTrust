# Dashboard Demo Script: FR-7 Operations Control Plane & Cross-FR Walkthrough

This script walks an evaluator through the **FR-7 Operations Dashboard** (`frontend/`) and shows how it surfaces **FR-1 through FR-6** end-to-end without leaving the browser except to trigger simulated edge-node events via `fogtrust_crypto.node_sim`.

---

## 1. Prerequisites & Launch

1. **Start the Django broker** (from `backend/`):
   ```powershell
   python manage.py migrate
   python manage.py seed_demo_users
   python manage.py runserver 127.0.0.1:8000
   ```
2. **Start the React dashboard** (from `frontend/`):
   ```powershell
   npm run dev
   ```
   Open `http://127.0.0.1:5173/`. Ensure **Demo Data Mode** is toggled **off** for live broker verification (or toggle it **on** for offline UI-only walkthroughs).

---

## 2. Walkthrough Steps (FR-7 + FR-1 to FR-6)

1. **Session & RBAC Enforcement (FR-7)**
   - Sign in as **Administrator** (`POST /api/v1/auth/login/` using HttpOnly `fogtrust_session` cookie and rotating `X-CSRFToken`).
   - Point out the role indicator, idle session timer, and full navigation tabs in the sidebar.

2. **One-Time Enrollment Token & Edge Node Registration (FR-1)**
   - Open **Enrollment Tokens** (`/tokens`) and create a 15-minute token (`POST /api/v1/enrollment-tokens/`).
   - Highlight the **single-reveal modal** (raw token shown once; database persists only `token_hash`).
   - Enroll a simulated node via CLI:
     ```powershell
     python -m fogtrust_crypto.node_sim keygen --key-file keys/lab-pi-01.key
     $env:FOGTRUST_ENROLL_TOKEN = "<token>"
     python -m fogtrust_crypto.node_sim enroll --key-file keys/lab-pi-01.key --name lab-pi-01
     ```
   - Open **Edge Nodes** (`/nodes`) and confirm `lab-pi-01` appears with its status, capacity, and SHA-256 public key fingerprint.

3. **Signed Heartbeats & Replay Detection (FR-2 / T2)**
   - Send an honest heartbeat and then a replayed heartbeat:
     ```powershell
     python -m fogtrust_crypto.node_sim heartbeat --key-file keys/lab-pi-01.key
     python -m fogtrust_crypto.node_sim heartbeat --key-file keys/lab-pi-01.key --behaviour replayer --count 2
     ```
   - Open **Evidence View** (`/decisions`) and filter by decision/reason (`HEARTBEAT_REPLAYED`). Inspect `rules_fired` (`nonce_unique` failed) and non-secret evidence (`counter`, `nonce_prefix`).

4. **Task Dispatch, Idempotency & Encrypted Results (FR-3, FR-5 / T4)**
   - Open **Task Queue** (`/tasks`) and submit a task (`checksum`, `word_count`, or `sensor_average`). Re-submitting with the same `Idempotency-Key` triggers `409 DUPLICATE_SUBMISSION`.
   - Submit an honest encrypted result and a tampered ciphertext test (`T4`):
     ```powershell
     python -m fogtrust_crypto.node_sim result --key-file keys/lab-pi-01.key --task-id <TASK_ID> --payload '{"checksum": "abc123"}'
     python -m fogtrust_crypto.node_sim result --key-file keys/lab-pi-01.key --task-id <TASK_ID> --behaviour tamper_ciphertext
     ```
   - Confirm `RESULT_INTEGRITY_FAILED` appears in **Evidence View** without exposing raw ciphertexts or keys.

5. **Trust Score & Versioned Policy (FR-4)**
   - Open **Edge Nodes** and **Trust Policy** (`/policy`) to show live trust scores, admission threshold (`>= 70`), and immutable policy versioning with mandatory `change_reason`.

6. **Two-Factor Node Revocation (FR-6 / T5)**
   - In **Edge Nodes**, click **Revoke** on `lab-pi-01`, enter the exact `confirm_name` and a `reason` (`>= 10` characters).
   - Re-run `python -m fogtrust_crypto.node_sim heartbeat --key-file keys/lab-pi-01.key` and show the broker refuses it with `NODE_REVOKED`.

7. **Hash-Chained Audit Log & Sanitized Export (FR-7)**
   - Open **Audit Log** (`/audit`) and click **Verify Hash Chain** (`POST /api/v1/audit/verify/`) to confirm sequential SHA-256 integrity.
   - Open **Reports** (`/reports`) and export JSON/CSV to show operational summaries with keys, token hashes, ciphertexts, passwords, and IPs stripped.
