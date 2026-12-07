# Veriem

Veriem is a local internal image verification service. Authenticated staff can upload images, run offline AI-generation detection (`veriem/ensemble-commfor2026-raiw10` with in-memory C2PA provenance validation), inspect verdicts, and export or verify cryptographically signed reports.

## Architecture

| Component | Technology | Details |
| :--- | :--- | :--- |
| Reverse Proxy | Nginx | Terminates TLS on `https://localhost:8443` and redirects HTTP (`8080`) to HTTPS |
| Backend | Python 3.13+, FastAPI, SQLAlchemy 2.0 | Async API with offloaded inference, hashing, encryption, and DB work |
| Database | PostgreSQL 18 | Project-local instance on `127.0.0.1:5433` enforcing `hostssl` (`verify-full`) |
| Detection | Local AI Ensemble + C2PA | Offline model weights with startup manifest verification and in-memory C2PA checks |
| Frontend | React, TypeScript, Vite | Bundled local assets with strict Content Security Policy (zero external calls) |

## Security Highlights

- **Offline by design:** Model weights are verified against a local manifest at startup and run completely offline. Frontend assets and fonts are bundled locally.
- **In-memory upload handling:** Uploaded images are streamed into bounded memory buffers rather than written to plaintext temporary files.
- **Encrypted storage:** Stored images are encrypted with AES-256-GCM bound to each upload ID, with integrity checks on every read.
- **Signed verdict reports:** Reports are canonicalized (RFC 8785) and signed with ECDSA-P256 using a dedicated report-signing certificate.
- **Immutable audit trail:** Uploads, reports, and audit logs are append-only in PostgreSQL, and audit entries are SHA-256 hash-chained.

## Prerequisites

- Python 3.13+
- Node.js and npm
- PostgreSQL 18 binaries available on `PATH` (or configured for local init)
- OpenSSL
- Nginx
- Optional: CUDA-capable GPU with matching PyTorch wheel (`cu126` or `cu130`)

## Local Setup

### 1. Backend environment

```powershell
python -m venv backend\.venv
backend\.venv\Scripts\python.exe -m pip install --upgrade pip

# Install PyTorch (adjust cu126/cu130 to match your CUDA driver, or use CPU wheels)
backend\.venv\Scripts\pip.exe install torch torchvision --index-url https://download.pytorch.org/whl/cu126

backend\.venv\Scripts\pip.exe install -e ".\backend[dev]"
```

### 2. Local PKI and encryption keys

```powershell
backend\.venv\Scripts\python.exe scripts\init_pki.py
```

### 3. Database and environment configuration

Initialize the project-local PostgreSQL cluster, generate `.env`, and run migrations:

```powershell
backend\.venv\Scripts\python.exe scripts\init_db.py
cd backend
.\.venv\Scripts\alembic.exe upgrade head
cd ..
```

### 4. Model weights

Download the model weights locally and verify them with the offline smoke test:

```powershell
backend\.venv\Scripts\python.exe scripts\download_model.py
backend\.venv\Scripts\python.exe scripts\smoke_test_model.py
```

### 5. Initial administrator account

```powershell
cd backend
.\.venv\Scripts\python.exe -m app.cli.bootstrap_admin --username admin --display-name "Security Admin"
cd ..
```

### 6. Frontend build and Nginx config

```powershell
cd frontend
npm install
npm run build
cd ..
backend\.venv\Scripts\python.exe scripts\render_nginx_conf.py
```

### 7. Start the stack

Start PostgreSQL, FastAPI, and Nginx:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\dev_ctl.ps1 start
```

Open `https://localhost:8443` in your browser. Requests to `http://localhost:8080` automatically redirect to HTTPS.

## Running Tests

**Backend:**

```powershell
cd backend
.\.venv\Scripts\pytest.exe
```

**Frontend:**

```powershell
cd frontend
npm run test
npm run build
```

## Trusting the Local Root CA (Optional, Windows)

Veriem keeps `.local/pki/root/root-ca.crt` project-local and never modifies OS certificate stores automatically. To avoid browser warnings for `https://localhost:8443`, you can import the root CA into your CurrentUser store:

```powershell
# Add to CurrentUser Trusted Root store
certutil -user -addstore Root ".local\pki\root\root-ca.crt"

# Remove from CurrentUser Trusted Root store
certutil -user -delstore Root "Veriem Internal Root CA"
```

## Backup and Restore

Backups are encrypted using a dedicated key at `.local/keys/backup.key`.

**Create a backup:**

```powershell
backend\.venv\Scripts\python.exe scripts\backup.py
```

**Restore from a backup:**

```powershell
backend\.venv\Scripts\python.exe scripts\restore.py --archive .local\backups\<file>.veriembak --yes
```
