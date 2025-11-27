#!/usr/bin/env python3
"""
scripts/gen_cert.py
Generate and sign an entity (server or client) certificate using the CA
created by gen_ca.py.

Outputs:
  certs/<name>_key.pem
  certs/<name>_cert.pem

Usage:
  python scripts/gen_cert.py --name server --cn server.local
  python scripts/gen_cert.py --name client --cn client.local
  python scripts/gen_cert.py --name test --cn test.local --days 365 --force
"""

import argparse
import os
import sys
import tempfile
from datetime import datetime, timedelta

from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

# === Paths ===
BASE_DIR = os.path.dirname(os.path.dirname(__file__))
CERTS_DIR = os.path.join(BASE_DIR, "certs")
CA_KEY_PATH = os.path.join(CERTS_DIR, "ca_key.pem")
CA_CERT_PATH = os.path.join(CERTS_DIR, "ca_cert.pem")


def ensure_certs_dir():
    if not os.path.isdir(CERTS_DIR):
        os.makedirs(CERTS_DIR, exist_ok=True)


def write_file_atomic(path: str, data: bytes, mode: int = 0o600):
    """Write securely and atomically (cross-platform)."""
    dirpath = os.path.dirname(path)
    fd, tmp_path = tempfile.mkstemp(dir=dirpath)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        try:
            os.replace(tmp_path, path)
        except AttributeError:
            if os.path.exists(path):
                os.remove(path)
            os.rename(tmp_path, path)
        try:
            os.chmod(path, mode)
        except Exception:
            pass
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except Exception:
                pass


def load_ca():
    """Load CA key and certificate."""
    if not (os.path.exists(CA_KEY_PATH) and os.path.exists(CA_CERT_PATH)):
        print("Error: CA key/cert not found. Run gen_ca.py first.")
        sys.exit(1)

    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    ca_key = load_pem_private_key(open(CA_KEY_PATH, "rb").read(), password=None, backend=default_backend())
    ca_cert = x509.load_pem_x509_certificate(open(CA_CERT_PATH, "rb").read(), default_backend())
    return ca_key, ca_cert


def generate_entity_cert(name: str, cn: str, org: str, days: int, key_size: int, ca_key, ca_cert):
    """Generate RSA keypair and sign with CA."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=key_size, backend=default_backend())

    subject = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, cn),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
    ])

    issuer = ca_cert.subject
    now = datetime.utcnow()
    cert_builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=days))
        # Basic extensions
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .add_extension(x509.KeyUsage(
            digital_signature=True,
            key_encipherment=True,
            content_commitment=False,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=False,
            crl_sign=False,
            encipher_only=False,
            decipher_only=False
        ), critical=True)
    )

    cert = cert_builder.sign(private_key=ca_key, algorithm=hashes.SHA256(), backend=default_backend())

    key_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )

    cert_pem = cert.public_bytes(serialization.Encoding.PEM)

    return key_pem, cert_pem, cert


def fingerprint_sha256(cert: x509.Certificate) -> str:
    fp = cert.fingerprint(hashes.SHA256())
    return ":".join("{:02X}".format(b) for b in fp)


def main():
    parser = argparse.ArgumentParser(description="Generate and sign an entity certificate using the CA.")
    parser.add_argument("--name", required=True, help="Base name (e.g. 'server' or 'client')")
    parser.add_argument("--cn", required=True, help="Common Name (CN)")
    parser.add_argument("--org", default="CS-SecureChat", help="Organization Name")
    parser.add_argument("--days", type=int, default=825, help="Validity in days (default 825 ~ 27 months)")
    parser.add_argument("--key-size", type=int, default=2048, help="RSA key size in bits")
    parser.add_argument("--force", action="store_true", help="Overwrite existing files")
    args = parser.parse_args()

    ensure_certs_dir()

    key_path = os.path.join(CERTS_DIR, f"{args.name}_key.pem")
    cert_path = os.path.join(CERTS_DIR, f"{args.name}_cert.pem")

    if (os.path.exists(key_path) or os.path.exists(cert_path)) and not args.force:
        print("Error: target files already exist. Use --force to overwrite.")
        sys.exit(1)

    ca_key, ca_cert = load_ca()
    key_pem, cert_pem, cert = generate_entity_cert(args.name, args.cn, args.org, args.days, args.key_size, ca_key, ca_cert)

    write_file_atomic(key_path, key_pem)
    write_file_atomic(cert_path, cert_pem, mode=0o644)

    print(f"Generated entity certificate for '{args.name}'")
    print("  Private key (DO NOT COMMIT):", key_path)
    print("  Certificate:", cert_path)
    print("  SHA-256 fingerprint:", fingerprint_sha256(cert))
    print("Done.")


if __name__ == "__main__":
    main()
