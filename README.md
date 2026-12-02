# Veriem — Internal Image Verification Service

100% local web application for authenticated staff to upload images, run local AI-generation detection (`veriem/ensemble-commfor2026-raiw10` on CPU with in-memory C2PA provenance validation), inspect results, and download or verify cryptographically signed verdict reports.

## Local Setup & Bootstrap

1. **Create Python virtual environment and install backend dependencies:**
   ```powershell
   python -m venv backend\.venv
   backend\.venv\Scripts\python.exe -m pip install --upgrade pip
   # Use cu126 or cu130 matching your CUDA driver
   backend\.venv\Scripts\pip.exe install torch torchvision --index-url https://download.pytorch.org/whl/cu126
   backend\.venv\Scripts\pip.exe install -e ".\backend[dev]"
   ```
2. **Initialize local OpenSSL PKI and encryption keys:**
   ```powershell
   backend\.venv\Scripts\python.exe scripts\init_pki.py
   ```
3. **Initialize project-local PostgreSQL 18 (TLS `verify-full`) and `.env`:**
   ```powershell
   backend\.venv\Scripts\python.exe scripts\init_db.py
   cd backend
   .\.venv\Scripts\alembic.exe upgrade head
   cd ..
   ```
4. **Download model weights locally and run offline GPU smoke test:**
   ```powershell
   backend\.venv\Scripts\python.exe scripts\download_model.py
   backend\.venv\Scripts\python.exe scripts\smoke_test_model.py
   ```
5. **Bootstrap initial administrator account:**
   ```powershell
   cd backend
   .\.venv\Scripts\python.exe -m app.cli.bootstrap_admin --username admin --display-name "Security Admin"
   cd ..
   ```
6. **Build frontend & render Nginx config:**
   ```powershell
   cd frontend
   npm install
   npm run build
   cd ..
   backend\.venv\Scripts\python.exe scripts\render_nginx_conf.py
   ```
7. **Start services (PostgreSQL, FastAPI, Nginx):**
   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts\dev_ctl.ps1 start
   ```
   Open `https://localhost:8443` (HTTP `http://localhost:8080` redirects to HTTPS).

## Optional: Trusting the Local Root CA in Windows (CurrentUser Only)

Veriem keeps `.local/pki/root/root-ca.crt` strictly project-local and never modifies OS trust stores automatically. If you want your local browser to trust `https://localhost:8443` without a self-signed CA warning:

- **Import to CurrentUser Trusted Root store:**
  ```powershell
  certutil -user -addstore Root ".local\pki\root\root-ca.crt"
  ```
- **Remove from CurrentUser Trusted Root store:**
  ```powershell
  certutil -user -delstore Root "Veriem Internal Root CA"
  ```

## Backup & Restore

- **Create encrypted backup** (uses separate `.local/keys/backup.key`):
  ```powershell
  backend\.venv\Scripts\python.exe scripts\backup.py
  ```
- **Restore from encrypted backup:**
  ```powershell
  backend\.venv\Scripts\python.exe scripts\restore.py --archive .local\backups\<file>.veriembak --yes
  ```
