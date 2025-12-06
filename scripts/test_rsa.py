#!/usr/bin/env python3
"""
Quick RSA sign/verify test.

This script uses existing certs/private keys in ./certs:
- server_key.pem and server_cert.pem (if present)
- client_key.pem and client_cert.pem (if present)

It signs a short message with server private key and verifies with server cert public key.
"""

import sys, os
# ensure repo root on path when run as module; python -m scripts.test_rsa does this automatically
from utils.rsa_signer import load_private_key, load_public_key_from_cert, sign_bytes, verify_signature

BASE = os.path.join(os.path.dirname(os.path.dirname(__file__)), "certs")
server_key = os.path.join(BASE, "server_key.pem")
server_cert = os.path.join(BASE, "server_cert.pem")

if not (os.path.exists(server_key) and os.path.exists(server_cert)):
    print("ERROR: server_key.pem or server_cert.pem not found in certs/. Run gen_ca.py and gen_cert.py first.")
    sys.exit(2)

priv = load_private_key(server_key)
pub = load_public_key_from_cert(server_cert)

msg = b"test message for RSA-PSS signing"
sig = sign_bytes(priv, msg)
ok = verify_signature(pub, msg, sig)

print("Message:", msg)
print("Signature (hex):", sig.hex()[:80] + ("..." if len(sig.hex())>80 else ""))
print("Verification result:", ok)

# Negative test: tamper message
tampered = b"test message for RSA-PSS signing!"
ok2 = verify_signature(pub, tampered, sig)
print("Tampered verification (should be False):", ok2)
sys.exit(0 if ok and not ok2 else 3)
