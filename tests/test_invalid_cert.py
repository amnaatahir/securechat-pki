# tests/test_invalid_cert.py
import os
from pathlib import Path
import time
import json
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import datetime
import pytest

from utils import cert_validator

EVIDENCE_DIR = Path("tests/evidence")
EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)

def make_self_signed_cert(common_name: str, valid_from: datetime.datetime, valid_to: datetime.datetime, ca_key=None):
    """
    Create a self-signed cert (or signed by ca_key if provided).
    Returns (cert_obj, private_key)
    """
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    builder = x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
    builder = builder.public_key(key.public_key())
    builder = builder.serial_number(x509.random_serial_number())
    builder = builder.not_valid_before(valid_from)
    builder = builder.not_valid_after(valid_to)
    builder = builder.add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    cert = builder.sign(private_key=key, algorithm=hashes.SHA256())
    return cert, key

def test_expired_and_forged_certs():
    """
    - Create an expired cert and ensure cert_validator marks it invalid by date.
    - Create a cert signed by a different CA and ensure signature verification fails.
    Save results to tests/evidence/invalid_cert.json
    """
    now = datetime.datetime.utcnow()
    past_from = now - datetime.timedelta(days=365 * 5)
    past_to = now - datetime.timedelta(days=365 * 4)  # expired long ago

    # expired cert (self-signed)
    expired_cert, expired_key = make_self_signed_cert("expired.local", past_from, past_to)

    # valid CA and a cert signed by *that* CA (we simulate forging by building a cert and not using same CA)
    ca_cert, ca_key = make_self_signed_cert("myCA.local",
                                           now - datetime.timedelta(days=1),
                                           now + datetime.timedelta(days=365))
    # make a cert that is signed by a DIFFERENT key (so signature should not verify against ca_cert)
    other_cert, other_key = make_self_signed_cert("forged.local",
                                                 now - datetime.timedelta(days=1),
                                                 now + datetime.timedelta(days=365))

    # Convert to PEM
    expired_pem = expired_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    other_pem = other_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")

    # Use cert_validator functions
    expired_ok = cert_validator.is_cert_valid_now(expired_cert)
    forged_ok = cert_validator.verify_cert_signed_by_ca(other_cert, ca_cert)

    out = {
        "expired_cert_valid_now": expired_ok,
        "forged_cert_verified_by_ca": forged_ok,
        "notes": [
            "expired_cert_valid_now should be False",
            "forged_cert_verified_by_ca should be False"
        ]
    }

    p = EVIDENCE_DIR / "invalid_cert.json"
    p.write_text(json.dumps(out, indent=2))
    assert expired_ok is False
    assert forged_ok is False
