#!/usr/bin/env python3
"""
utils/dh_exchange.py

X25519 Ephemeral Diffie-Hellman helpers.
Provides functions used directly by client.py and server.py:
- generate_x25519_keypair()
- load_public_bytes()
- derive_shared_key()
"""
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives import hashes, serialization

def generate_x25519_keypair():
    """
    Generates an X25519 private key and returns:
    (private_key_object, public_key_bytes)
    public_key_bytes are the RAW 32-byte representation.
    """
    priv = x25519.X25519PrivateKey.generate()
    pub_obj = priv.public_key()
    pub = pub_obj.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )
    return priv, pub

def load_public_bytes(pub_bytes: bytes):
    """Load peer's public key bytes into an X25519PublicKey object."""
    if not isinstance(pub_bytes, (bytes, bytearray)):
        raise TypeError("pub_bytes must be bytes")
    return x25519.X25519PublicKey.from_public_bytes(bytes(pub_bytes))

def derive_shared_key(priv, peer_pub, length: int = 16) -> bytes:
    """
    Derive a shared secret using X25519, then hash with SHA-256
    and truncate to `length` bytes (default = 16 for AES-128).
    """
    shared = priv.exchange(peer_pub)
    digest = hashes.Hash(hashes.SHA256())
    digest.update(shared)
    full = digest.finalize()
    return full[:length]   # AES-128 = 16 bytes
