#!/usr/bin/env python3
"""
scripts/gen_ca.py
Generate a self-signed CA certificate and its private key.

Outputs:
  certs/ca_key.pem   (PEM private key, unencrypted - DO NOT COMMIT)
  certs/ca_cert.pem  (PEM certificate - committing public cert is optional)

Usage:
  python scripts/gen_ca.py
  python scripts/gen_ca.py --cn "My Course CA" --days 3650 --force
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

CERTS_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "certs")
KEY_PATH = os.path.join(CERTS_DIR, "ca_key.pem")
CERT_PATH = os.path.join(CERTS_DIR, "ca_cert.pem")


def ensure_certs_dir():
    if not os.path.isdir(CERTS_DIR):
        os.makedirs(CERTS_DIR, exist_ok=True)


def write_file_atomic(path: str, data: bytes, mode: int = 0o600):
    # Write to a temp file then atomically replace (works on Windows and Linux)
    dirpath = os.path.dirname(path)
    fd, tmp_path = tempfile.mkstemp(dir=dirpath)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        try:
            os.replace(tmp_path, path)
        except AttributeError:
            # fallback for Python versions without os.replace
            os.remove(path) if os.path.exists(path) else None
            os.rename(tmp_path, path)
        # Try to set mode; on Windows this is best-effort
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


def generate_ca(cn: str, org: str, days: int, key_size: int = 2048):
    # Generate RSA key
    key = rsa.generate_private_key(public_exponent=65537, key_size=key_size, backend=default_backend())

    # Build subject / issuer (self-signed)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
        ]
    )

    now = datetime.utcnow()
    cert_builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=days))
        # CA extensions
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, key_encipherment=False, content_commitment=True,
                                     data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                     crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
    )

    cert = cert_builder.sign(private_key=key, algorithm=hashes.SHA256(), backend=default_backend())

    # PEM serialization
    key_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,  # readable for OpenSSL tools
        encryption_algorithm=serialization.NoEncryption(),  # DO NOT encrypt here (easier tests); never commit the key
    )

    cert_pem = cert.public_bytes(serialization.Encoding.PEM)

    return key_pem, cert_pem, cert


def fingerprint_sha256(cert: x509.Certificate) -> str:
    fp = cert.fingerprint(hashes.SHA256())
    return ":".join("{:02X}".format(b) for b in fp)


def main():
    parser = argparse.ArgumentParser(description="Generate CA key and self-signed certificate.")
    parser.add_argument("--cn", default="SecureChat Course CA", help="Common Name (CN) for the CA certificate")
    parser.add_argument("--org", default="CS-SecureChat", help="Organization Name")
    parser.add_argument("--days", type=int, default=3650, help="Validity period in days (default 10 years)")
    parser.add_argument("--key-size", type=int, default=2048, help="RSA key size in bits (default 2048)")
    parser.add_argument("--force", action="store_true", help="Overwrite existing files")
    args = parser.parse_args()

    ensure_certs_dir()

    if os.path.exists(KEY_PATH) or os.path.exists(CERT_PATH):
        if not args.force:
            print("Error: CA files already exist. Use --force to overwrite.")
            print("Paths:", KEY_PATH, CERT_PATH)
            sys.exit(1)
        else:
            print("Warning: overwriting existing CA files.")

    print("Generating CA private key and self-signed certificate...")
    key_pem, cert_pem, cert = generate_ca(args.cn, args.org, args.days, key_size=args.key_size)

    write_file_atomic(KEY_PATH, key_pem)
    write_file_atomic(CERT_PATH, cert_pem, mode=0o644)

    print("Wrote:")
    print("  Private key (DO NOT COMMIT):", KEY_PATH)
    print("  CA cert:", CERT_PATH)
    print("CA SHA-256 fingerprint:", fingerprint_sha256(cert))
    print("Done. Keep the private key secret. Add certs/*_key.pem to .gitignore (already done).")


if __name__ == "__main__":
    main()
