# API Security & Risk Intelligence Platform

This is a defensive, educational API security testing platform for a controlled local lab. It is not an official OWASP, CVSS, or commercial scanner implementation. Any in-app score is explicitly labeled **project-defined**.

## Native local development

Docker, Docker Compose, PostgreSQL, Redis, and Celery are optional future stretch scope. The required development stack runs entirely as native local processes:

- FastAPI + Uvicorn backend;
- SQLite database at `./api-security.db` by default;
- React + Tailwind frontend started by Vite;
- FastAPI + Uvicorn with a process-local `ThreadPoolExecutor` for scan jobs;
- synthetic vulnerable-lab API domains, each bound to a different loopback port.

## Setup on a fresh machine

1. Install Python 3.12+ and Node.js 22+.
2. Copy `.env.example` to `.env`. Replace every `replace-with-*` value with a local, synthetic value; never commit `.env`.
3. Set the variables for the current PowerShell session:

   ```powershell
   Get-Content .env | Where-Object { $_ -match '^[^#].+=' } | ForEach-Object {
     $name, $value = $_ -split '=', 2
     Set-Item -Path "Env:$name" -Value $value
   }
   ```

4. Install backend dependencies and create the SQLite schema:

   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   python -m pip install -r backend/requirements-dev.txt
   Set-Location backend
   alembic upgrade head
   python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --workers 1
   ```

5. In a second terminal, install and run the frontend:

   ```powershell
   Set-Location frontend
   npm ci
   npm run dev
   ```

## Scan execution deployment mode

The current scan runner is intentionally supported as a single-process development deployment:

- Scan execution uses a process-local `ThreadPoolExecutor`; it is not a distributed job queue.
- Runtime detector configuration, including authorized credentials and tokens, exists only in that process's memory and is never reconstructed from the database.
- Start FastAPI with exactly one worker. The supported command is `python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --workers 1`.
- If the process is lost, pending and running scans cannot resume. Startup reconciliation marks them failed with a sanitized explanation instead.
- Startup reconciliation assumes that only the intended single worker is running. Multiple workers can independently reconcile the same database and are not supported by this implementation.
- SQLite is intended for local development and low-concurrency testing, not high-concurrency production deployment.

Multi-worker deployment requires a future shared job coordinator, durable runtime-input handling that does not expose secrets, and worker ownership/lease coordination. Do not run this scanner with multiple FastAPI workers until those safeguards exist.

6. In a third terminal, install lab dependencies and start its separate local processes:

   ```powershell
   python -m pip install -r lab/requirements-dev.txt
   .\scripts\run_lab.ps1 -KeepRunning
   ```

The backend is at `http://127.0.0.1:8000`, the UI at `http://127.0.0.1:5173`, and lab domains at ports 8101–8107. Nothing binds to a public interface.

## Controlled lab

The lab contains synthetic identities only, and paired `/vuln` and `/secure` behavior for object/function/property authorization, JWT handling, payments, orders, inventory, and GraphQL. The public contract intentionally excludes `/internal/diagnostics` (shadow endpoint); `/v1/*` is a deprecated but reachable zombie set. Exact expected outcomes are in [GROUND_TRUTH.md](lab/GROUND_TRUTH.md).

## Discovery-to-scan workflow

Discovery and scan setup are available through the authenticated HTTP API. Create a project and register its API with the intended `base_url`, then import a document:

```http
POST /apis/{api_id}/discovery/import
Authorization: Bearer <access-token>
Content-Type: application/json

{"format":"openapi","content":"<OpenAPI 3.x document as text>"}
```

Use `"format":"postman"` for a Postman Collection v2.1 document. The owner can inspect the resulting inventory with `GET /apis/{api_id}/endpoints`; importing the same `(path, method)` more than once into that API does not create duplicates. The `imported` count reports only newly added endpoints.

Create a scan with `POST /apis/{api_id}/scans`. The default misconfiguration scan uses the imported inventory and requires both `GET` and `POST` for each selected path. Other detectors require their configured paths and methods to exist in that API's inventory. Scan creation and result access remain scoped to the owning user and API.

Imports parse endpoint metadata only; they do not fetch URLs or execute Postman scripts. During scanning, requests use the API's registered `base_url`, not a server URL from the imported document, and remain subject to the controlled-target allowlist and HTTP safety checks. Traffic ingestion remains a separate way to add observed endpoints to the same API inventory.

## Dashboard and navigation

After starting the frontend and backend, open `http://127.0.0.1:5173` and register or sign in. The access token stays in browser memory only; refreshing the page requires signing in again. Protected dashboard pages redirect to sign-in when no in-memory session exists, and a backend `401` clears the session.

Use the sidebar to move between Dashboard, APIs, Discovery, and Scans:

1. Create a project and register an API with its controlled base URL from **APIs**.
2. Select the API and use **Discovery** to import an OpenAPI 3.x or Postman Collection v2.1 file. The endpoint inventory is available from the API details page.
3. Use **Start scan** to run the existing misconfiguration detector against an inventory path that has both `GET` and `POST` operations. The dashboard does not accept a replacement target URL; backend ownership, inventory validation, and target allowlisting remain authoritative.
4. Open a scan to review its execution state, detector results, summary, and findings. Pending or running scan details refresh automatically; findings link to their existing lifecycle and remediation views.

The dashboard derives project, API, scan, and status totals from authenticated backend responses. It shows recent scan records returned by each API's scan list; it does not estimate missing data. The scan setup currently exposes the credential-free misconfiguration detector only. Credential-dependent detectors remain available through the backend API, but the dashboard intentionally does not collect or display API credentials or authentication tokens. Navigation and tables adapt to narrow screens; wide inventories can scroll horizontally.

## Scan reports and exports

Open a completed scan from **Scans** or an API's scan list to view its report. The report displays the associated API, scan completion time, detectors recorded as executed, the existing risk assessment, counts by finding severity, and each finding's issue code, endpoint, lifecycle status, available description, and remediation records/notes.

Use **Download JSON** for the structured report or **Download CSV** for a spreadsheet-friendly findings export. Both exports require authentication and enforce scan ownership; reports are available only after scan completion. The CSV includes a scan-level row with blank finding columns when a scan has no findings. JSON and CSV include finding status and persisted remediation information but exclude raw evidence, detector details, scan configuration, and API target URLs. Descriptions use the repository's issue-risk rationale when an issue code is known; legacy findings without a known code have no per-finding description. Detector-specific remediation guidance references are not persisted with findings, so the report includes remediation recommendations and notes only when a remediation record exists. The overall assessment may be marked incomplete when the source scan contains unscored findings.

## Verification

```powershell
ruff check backend
pytest backend
pip-audit -r backend/requirements.txt

ruff check lab
pytest lab
pip-audit -r lab/requirements.txt

Set-Location frontend
npm audit
npm test
npm run lint
npm run build
```

## Security boundaries

- Secrets come from environment variables only and are never logged.
- Future target-calling features must call `validate_controlled_target` before making a request.
- The default target allowlist contains loopback hosts/ranges only.
- The project does not execute arbitrary user-supplied code or shell commands.
- Future stored evidence and logs must sanitize tokens, credentials, and card-like values.

## Authentication security limitations

Authentication protections remain limited to the supported local, single-worker deployment. The following limitations make this unsuitable for network-accessible or multi-worker use without additional controls.

**Process-local login-attempt throttling.** On the fifth failed login from a direct client address within a rolling 15-minute window, and on later requests from that address, `POST /auth/login` returns HTTP 429 with a `Retry-After` header. Invalid emails and passwords use the same response; a successful login does not count as a failure and clears that address's accumulated failures. Once an address is limited, all login requests from it—including requests with correct credentials—receive 429 until the window expires; clients sharing an address share the same limit. The limiter uses the socket peer address (`request.client.host`), ignores forwarded-IP headers, stores at most 10,000 client entries, and expires old attempts. It is in process memory: it resets on restart and is not shared across workers. The supported one-worker local deployment remains required. This is not a distributed or production-grade rate limiter; deployments behind a proxy need explicit trusted-proxy configuration and a shared limiter before external exposure.

**No token revocation.** Access tokens are stateless HS256 JWTs. Once issued, a token remains valid until its expiry timestamp. Logging out, changing a password, or deleting a user account does not invalidate tokens that are already in circulation. The default token lifetime is 30 minutes (`JWT_ACCESS_TOKEN_MINUTES`). A production deployment would require a token denylist (e.g., a Redis set keyed on `jti`) or short-lived tokens combined with a refresh-token flow to support revocation.

