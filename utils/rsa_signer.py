#!/usr/bin/env python3
"""
utils/rsa_signer.py

RSA sign / verify utilities using RSA-PSS + SHA-256.

Functions:
- load_private_key(path, password=None) -> private_key_obj
- load_public_key_from_cert(cert_path) -> public_key_obj
- sign_bytes(private_key, data: bytes) -> signature (bytes)
- verify_signature(public_key, data: bytes, signature: bytes) -> bool
- compute_sha256(data: bytes) -> bytes (digest)
"""

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography import x509
from cryptography.hazmat.backends import default_backend
import os


def load_private_key(path: str, password: bytes = None):
    """Load a PEM private key from path. password should be bytes if the key is encrypted."""
    if not os.path.exists(path):
        raise FileNotFoundError(f"Private key not found: {path}")
    data = open(path, "rb").read()
    return serialization.load_pem_private_key(data, password=password, backend=default_backend())


def load_public_key_from_cert(cert_path: str):
    """Load an X.509 cert and return its public key object."""
    if not os.path.exists(cert_path):
        raise FileNotFoundError(f"Certificate not found: {cert_path}")
    cert = x509.load_pem_x509_certificate(open(cert_path, "rb").read(), default_backend())
    return cert.public_key()


def compute_sha256(data: bytes) -> bytes:
    digest = hashes.Hash(hashes.SHA256(), backend=default_backend())
    digest.update(data)
    return digest.finalize()


def sign_bytes(private_key, data: bytes) -> bytes:
    """
    Sign data bytes with RSA-PSS (SHA-256).
    Returns raw signature bytes.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data must be bytes")

    sig = private_key.sign(
        data,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )
    return sig


def verify_signature(public_key, data: bytes, signature: bytes) -> bool:
    """
    Verify a signature produced by sign_bytes.
    Returns True if signature is valid, False otherwise.
    """
    try:
        public_key.verify(
            signature,
            data,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return True
    except Exception:
        return False
