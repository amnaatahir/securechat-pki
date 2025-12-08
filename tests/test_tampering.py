# tests/test_tampering.py
import json
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
import base64
import pytest

EVIDENCE_DIR = Path("tests/evidence")
EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)

def sign_with_rsa_privkey(privkey, message: bytes) -> bytes:
    sig = privkey.sign(
        message,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256()
    )
    return sig

def verify_with_rsa_pubkey(pubkey, message: bytes, sig: bytes) -> bool:
    try:
        pubkey.verify(
            sig,
            message,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )
        return True
    except Exception:
        return False

def test_tampering_signature():
    # generate keypair
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = priv.public_key()

    # message and signature
    message = b"important message v1"
    sig = sign_with_rsa_privkey(priv, message)
    sig_b64 = base64.b64encode(sig).decode("ascii")

    # verify original — should pass
    ok_orig = verify_with_rsa_pubkey(pub, message, sig)

    # tamper the message
    tampered = b"important message v2"
    ok_tampered = verify_with_rsa_pubkey(pub, tampered, sig)

    evidence = {
        "message": message.decode("utf-8"),
        "sig_b64": sig_b64,
        "ok_original_verify": ok_orig,
        "ok_tampered_verify": ok_tampered,
        "note": "original verify should be True, tampered verify should be False"
    }

    p = EVIDENCE_DIR / "tampering_evidence.json"
    p.write_text(json.dumps(evidence, indent=2))
    assert ok_orig is True
    assert ok_tampered is False
