#!/usr/bin/env python3
"""
utils/cert_validator.py

Utility helpers for loading and validating X.509 certificates and private keys.

Provides:
- load_certificate(path) -> cryptography.x509.Certificate
- load_private_key(path, password=None) -> private key object
- is_cert_valid_now(cert) -> bool
- verify_cert_signed_by_ca(cert, ca_cert) -> bool
- get_cert_fingerprint(cert) -> str

Intended for local validation of CA <-> entity cert chains and basic checks.
"""

from datetime import datetime, timezone
import os
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.backends import default_backend


def load_certificate(path: str) -> x509.Certificate:
    """Load a PEM certificate from `path` and return an x509.Certificate."""
    if not os.path.exists(path):
        raise FileNotFoundError(f"Certificate not found: {path}")
    data = open(path, "rb").read()
    try:
        cert = x509.load_pem_x509_certificate(data, default_backend())
        return cert
    except ValueError:
        raise ValueError(f"Failed to parse certificate (not PEM or invalid): {path}")


def load_private_key(path: str, password: bytes = None):
    """Load a PEM private key (RSA/EC) from `path`. If encrypted, provide password bytes."""
    if not os.path.exists(path):
        raise FileNotFoundError(f"Private key not found: {path}")
    data = open(path, "rb").read()
    try:
        key = serialization.load_pem_private_key(data, password=password, backend=default_backend())
        return key
    except ValueError:
        raise ValueError(f"Failed to parse private key or bad password: {path}")


def get_cert_fingerprint(cert: x509.Certificate, algo=hashes.SHA256()) -> str:
    """Return hex-pair colon-delimited fingerprint (uppercase)."""
    fp = cert.fingerprint(algo)
    return ":".join("{:02X}".format(b) for b in fp)


def is_cert_valid_now(cert: x509.Certificate) -> bool:
    """Check certificate validity period (UTC-aware)."""
    now = datetime.now(timezone.utc)
    not_before = cert.not_valid_before.replace(tzinfo=timezone.utc) if cert.not_valid_before.tzinfo is None else cert.not_valid_before
    not_after = cert.not_valid_after.replace(tzinfo=timezone.utc) if cert.not_valid_after.tzinfo is None else cert.not_valid_after
    return (not_before <= now) and (now <= not_after)


def verify_cert_signed_by_ca(cert: x509.Certificate, ca_cert: x509.Certificate) -> bool:
    """
    Verify that `cert` is signed by `ca_cert`.
    Returns True if signature verifies and issuer matches CA subject.
    """
    # Quick issuer-subject check
    if cert.issuer != ca_cert.subject:
        return False

    # Verify signature
    public_key = ca_cert.public_key()
    try:
        # cryptography requires cert.signature_hash_algorithm attr for padding/algorithm selection
        sig_algo = cert.signature_hash_algorithm
        public_key.verify(
            signature=cert.signature,
            data=cert.tbs_certificate_bytes,
            padding=padding.PKCS1v15(),
            algorithm=sig_algo,
        )
        return True
    except Exception:
        return False


def validate_certificate(cert_path: str, ca_cert_path: str) -> dict:
    """
    High-level validator combining parsing, validity period and signature check.
    Returns dict with keys: ok (bool), reasons (list).
    """
    reasons = []
    try:
        cert = load_certificate(cert_path)
    except Exception as e:
        return {"ok": False, "reasons": [f"cert_load_error: {e}"]}

    try:
        ca_cert = load_certificate(ca_cert_path)
    except Exception as e:
        return {"ok": False, "reasons": [f"ca_load_error: {e}"]}

    # Validity period
    if not is_cert_valid_now(cert):
        reasons.append("expired_or_not_yet_valid")

    # Issuer check + signature verify
    if not verify_cert_signed_by_ca(cert, ca_cert):
        reasons.append("signature_or_issuer_mismatch")

    ok = (len(reasons) == 0)
    return {"ok": ok, "reasons": reasons, "cert_fingerprint": get_cert_fingerprint(cert), "subject": cert.subject.rfc4514_string()}
