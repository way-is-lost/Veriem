"""Initialize Varmint's project-local two-tier OpenSSL PKI and AES-256-GCM keys.

Creates:
- .local/pki/root/{root-ca.key, root-ca.crt}
- .local/pki/intermediate/{intermediate-ca.key, intermediate-ca.crt}
- .local/pki/leaf/{nginx.key, nginx.crt, nginx.fullchain.crt}
- .local/pki/leaf/{postgres.key, postgres.crt, postgres.fullchain.crt}
- .local/pki/leaf/{report-signing.key, report-signing.crt}
- .local/keys/{storage.key, backup.key}

Never touches any OS certificate store.
"""
from __future__ import annotations

import argparse
import os
import secrets
import shutil
import subprocess
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
INFRA_PKI_DIR = ROOT_DIR / "infra" / "pki"


def _openssl_bin() -> str:
    return os.environ.get("OPENSSL_BIN", "openssl")


def _run(cmd: list[str]) -> None:
    res = subprocess.run(cmd, cwd=str(ROOT_DIR), capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed ({res.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )


def _restrict_acl(path: Path) -> None:
    """Restrict file or directory ACL on Windows to current user only."""
    if os.name != "nt" or not path.exists():
        return
    username = os.environ.get("USERNAME")
    if not username:
        return
    cmd = ["icacls", str(path), "/inheritance:r", "/grant:r", f"{username}:(R,W)"]
    if path.is_dir():
        cmd = ["icacls", str(path), "/inheritance:r", "/grant:r", f"{username}:(OI)(CI)(F)"]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        print(f"Warning: icacls failed for {path}: {res.stderr.strip()}", file=sys.stderr)


def _gen_ec_key(openssl: str, out_key: Path) -> None:
    _run([
        openssl,
        "genpkey",
        "-algorithm",
        "EC",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-out",
        str(out_key),
    ])
    _restrict_acl(out_key)


def _write_chain(leaf_crt: Path, intermediate_crt: Path, out_fullchain: Path) -> None:
    out_fullchain.write_text(
        leaf_crt.read_text(encoding="utf-8") + intermediate_crt.read_text(encoding="utf-8"),
        encoding="utf-8",
    )


def init_pki(local_dir: Path, force: bool = False) -> None:
    openssl = _openssl_bin()
    if shutil.which(openssl) is None and not Path(openssl).exists():
        raise FileNotFoundError(f"OpenSSL binary not found: {openssl}")

    pki_dir = local_dir / "pki"
    root_dir = pki_dir / "root"
    inter_dir = pki_dir / "intermediate"
    leaf_dir = pki_dir / "leaf"
    keys_dir = local_dir / "keys"

    for d in (root_dir, inter_dir, leaf_dir, keys_dir):
        d.mkdir(parents=True, exist_ok=True)
    _restrict_acl(keys_dir)

    root_key = root_dir / "root-ca.key"
    root_crt = root_dir / "root-ca.crt"
    inter_key = inter_dir / "intermediate-ca.key"
    inter_csr = inter_dir / "intermediate-ca.csr"
    inter_crt = inter_dir / "intermediate-ca.crt"
    inter_srl = inter_dir / "intermediate-ca.srl"
    root_srl = root_dir / "root-ca.srl"

    sentinel = leaf_dir / "report-signing.crt"
    if sentinel.exists() and not force:
        print("PKI already initialized (pass --force to regenerate).")
    else:
        # 1. Root CA (ECDSA P-256, 10 years)
        _gen_ec_key(openssl, root_key)
        _run([
            openssl, "req", "-x509", "-new", "-nodes",
            "-key", str(root_key),
            "-sha256", "-days", "3650",
            "-config", str(INFRA_PKI_DIR / "openssl-root.cnf"),
            "-extensions", "v3_ca",
            "-out", str(root_crt),
        ])

        # 2. Intermediate CA (ECDSA P-256, pathlen:0, 5 years)
        _gen_ec_key(openssl, inter_key)
        _run([
            openssl, "req", "-new",
            "-key", str(inter_key),
            "-config", str(INFRA_PKI_DIR / "openssl-intermediate.cnf"),
            "-out", str(inter_csr),
        ])
        _run([
            openssl, "x509", "-req",
            "-in", str(inter_csr),
            "-CA", str(root_crt),
            "-CAkey", str(root_key),
            "-CAcreateserial",
            "-CAserial", str(root_srl),
            "-out", str(inter_crt),
            "-days", "1825",
            "-sha256",
            "-extfile", str(INFRA_PKI_DIR / "openssl-intermediate.cnf"),
            "-extensions", "v3_intermediate_ca",
        ])

        # 3. Leaf certificates signed by Intermediate CA (2 years)
        tls_specs = [
            ("nginx", "/O=Varmint Internal/OU=Web Edge/CN=localhost"),
            ("postgres", "/O=Varmint Internal/OU=Database/CN=127.0.0.1"),
        ]
        for name, subj in tls_specs:
            key = leaf_dir / f"{name}.key"
            csr = leaf_dir / f"{name}.csr"
            crt = leaf_dir / f"{name}.crt"
            fullchain = leaf_dir / f"{name}.fullchain.crt"
            _gen_ec_key(openssl, key)
            _run([
                openssl, "req", "-new",
                "-key", str(key),
                "-subj", subj,
                "-config", str(INFRA_PKI_DIR / "openssl-leaf-tls.cnf"),
                "-out", str(csr),
            ])
            _run([
                openssl, "x509", "-req",
                "-in", str(csr),
                "-CA", str(inter_crt),
                "-CAkey", str(inter_key),
                "-CAcreateserial",
                "-CAserial", str(inter_srl),
                "-out", str(crt),
                "-days", "730",
                "-sha256",
                "-extfile", str(INFRA_PKI_DIR / "openssl-leaf-tls.cnf"),
                "-extensions", "v3_leaf_tls",
            ])
            _write_chain(crt, inter_crt, fullchain)

        # 4. Dedicated Report Signing Leaf (OID 1.3.6.1.4.1.55555.1.1, NO serverAuth)
        sign_key = leaf_dir / "report-signing.key"
        sign_csr = leaf_dir / "report-signing.csr"
        sign_crt = leaf_dir / "report-signing.crt"
        _gen_ec_key(openssl, sign_key)
        _run([
            openssl, "req", "-new",
            "-key", str(sign_key),
            "-config", str(INFRA_PKI_DIR / "openssl-leaf-signing.cnf"),
            "-out", str(sign_csr),
        ])
        _run([
            openssl, "x509", "-req",
            "-in", str(sign_csr),
            "-CA", str(inter_crt),
            "-CAkey", str(inter_key),
            "-CAcreateserial",
            "-CAserial", str(inter_srl),
            "-out", str(sign_crt),
            "-days", "730",
            "-sha256",
            "-extfile", str(INFRA_PKI_DIR / "openssl-leaf-signing.cnf"),
            "-extensions", "v3_leaf_signing",
        ])

        # Verify all leaf certs against Root + Intermediate
        for crt_name in ("nginx.crt", "postgres.crt", "report-signing.crt"):
            _run([
                openssl, "verify",
                "-CAfile", str(root_crt),
                "-untrusted", str(inter_crt),
                str(leaf_dir / crt_name),
            ])
        print(f"PKI generated and verified in {pki_dir}")

    # 5. AES-256-GCM storage key & separate backup key
    for key_name in ("storage.key", "backup.key"):
        key_path = keys_dir / key_name
        if not key_path.exists() or force:
            key_path.write_text(secrets.token_hex(32) + "\n", encoding="utf-8")
            _restrict_acl(key_path)
            print(f"Generated 256-bit key: {key_path}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Initialize Varmint local PKI and encryption keys.")
    parser.add_argument("--force", action="store_true", help="Regenerate existing keys and certificates.")
    parser.add_argument("--local-dir", default=str(ROOT_DIR / ".local"), help="Target .local directory.")
    args = parser.parse_args()
    init_pki(Path(args.local_dir).resolve(), force=args.force)


if __name__ == "__main__":
    main()
