#!/usr/bin/env python3
"""
scripts/verify_session.py

Offline verifier for SecureChat session transcripts & receipts.

Usage examples:
  # Basic: compare transcript -> receipt hash (no signature verification)
  python scripts/verify_session.py --transcript transcripts/alice_session_123456.log --receipt receipts/alice_receipt_123456.json

  # With signer certificate (verify signature)
  python scripts/verify_session.py --transcript transcripts/alice_session_123456.log \
    --receipt receipts/alice_receipt_123456.json --cert certs/client_cert.pem

  # If you have many certs in certs/ and not sure which one, point to the dir:
  python scripts/verify_session.py --transcript transcripts/alice_session_123456.log \
    --receipt receipts/alice_receipt_123456.json --certdir certs/

Behavior:
 - Computes base64-encoded SHA256(transcript_text) and compares to receipt["transcript_hash"].
 - If receipt contains "signature" and user provides a certificate (PEM), verifies the signature using RSA-PSS/SHA256.
 - Prints a short human-readable report and exits 0 on full success, non-zero otherwise.
"""

from __future__ import annotations
import argparse
import base64
import json
import sys
import os
from pathlib import Path
import hashlib
from typing import Optional

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, ec
from cryptography.exceptions import InvalidSignature
from cryptography import x509

# ---- helpers ----
def compute_transcript_hash_b64(text: str) -> str:
    h = hashlib.sha256(text.encode("utf-8")).digest()
    return base64.b64encode(h).decode("ascii")

def load_json(path: Path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)

def find_cert_in_dir_by_fingerprint(certdir: Path, fingerprint: Optional[str]) -> Optional[Path]:
    """
    If fingerprint provided, scan PEM files in certdir for matching SHA256 fingerprint.
    fingerprint expected format like 'AA:BB:CC:...' (uppercase or lowercase).
    Returns the first match Path or None.
    """
    if not certdir.exists() or not certdir.is_dir():
        return None
    for p in certdir.glob("*.pem"):
        try:
            data = p.read_bytes()
            cert = x509.load_pem_x509_certificate(data)
            fp = cert.fingerprint(hashes.SHA256())
            fp_str = ":".join(f"{b:02X}" for b in fp)
            if fingerprint is None or fp_str.lower() == fingerprint.lower():
                return p
        except Exception:
            continue
    return None

def load_public_key_from_pem(path: Path):
    data = path.read_bytes()
    # try load certificate first
    try:
        cert = x509.load_pem_x509_certificate(data)
        return cert.public_key()
    except Exception:
        # try raw public key
        return serialization.load_pem_public_key(data)

def verify_signature_with_pubkey(pubkey, message_bytes: bytes, sig_b64: str) -> bool:
    if not sig_b64:
        return False
    sig = base64.b64decode(sig_b64)
    # We assume RSA-PSS with SHA256 if RSA; ECDSA otherwise
    try:
        if isinstance(pubkey, rsa.RSAPublicKey):
            pubkey.verify(
                sig,
                message_bytes,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                hashes.SHA256()
            )
            return True
        elif isinstance(pubkey, ec.EllipticCurvePublicKey):
            pubkey.verify(sig, message_bytes, ec.ECDSA(hashes.SHA256()))
            return True
        else:
            # try generic verify (may raise)
            pubkey.verify(sig, message_bytes)
            return True
    except InvalidSignature:
        return False
    except Exception:
        # unknown key type or failure
        raise

# ---- CLI ----
def parse_args():
    p = argparse.ArgumentParser(description="Verify transcript file vs receipt JSON (offline).")
    p.add_argument("--transcript", "-t", required=True, help="Path to transcript log file (transcripts/<user>_session_<ts>.log)")
    p.add_argument("--receipt", "-r", required=True, help="Path to receipt JSON (receipts/<user>_receipt_<ts>.json)")
    p.add_argument("--cert", "-c", required=False, help="PEM certificate file (to verify signature). If omitted, signature verification is skipped.")
    p.add_argument("--certdir", "-C", required=False, help="Directory with PEM certs to search (useful if you don't know exact cert file).")
    p.add_argument("--allow-missing-signature", action="store_true",
                   help="Treat missing signature in receipt as acceptable (only hash comparison will be performed).")
    return p.parse_args()

def main():
    args = parse_args()
    transcript_path = Path(args.transcript)
    receipt_path = Path(args.receipt)

    if not transcript_path.exists():
        print("ERROR: transcript file not found:", transcript_path)
        return 2
    if not receipt_path.exists():
        print("ERROR: receipt file not found:", receipt_path)
        return 3

    # read transcript
    try:
        with open(transcript_path, "r", encoding="utf-8") as f:
            transcript_text = f.read()
    except Exception as e:
        print("ERROR: failed to read transcript:", e)
        return 4

    # read receipt
    try:
        receipt = load_json(receipt_path)
    except Exception as e:
        print("ERROR: failed to read/parse receipt JSON:", e)
        return 5

    # compute transcript hash
    computed_hash_b64 = compute_transcript_hash_b64(transcript_text)
    receipt_hash = receipt.get("transcript_hash")
    ok_hash = (computed_hash_b64 == receipt_hash)

    print("Transcript:", transcript_path)
    print("Receipt   :", receipt_path)
    print("Computed transcript_hash (base64):", computed_hash_b64)
    print("Receipt transcript_hash          :", receipt_hash)
    print("Hash match:", "OK" if ok_hash else "MISMATCH")

    # signature verification if requested / available
    sig_b64 = receipt.get("signature", "")
    signer_cert_path = None
    signer_pubkey = None
    if args.cert:
        signer_cert_path = Path(args.cert)
        if not signer_cert_path.exists():
            print("ERROR: provided cert file does not exist:", signer_cert_path)
            return 6
        try:
            signer_pubkey = load_public_key_from_pem(signer_cert_path)
        except Exception as e:
            print("ERROR: failed to load public key from cert:", e)
            return 7
    elif args.certdir:
        fingerprint = receipt.get("cert_fingerprint")
        certdir_path = Path(args.certdir)
        found = find_cert_in_dir_by_fingerprint(certdir_path, fingerprint)
        if found:
            signer_cert_path = found
            try:
                signer_pubkey = load_public_key_from_pem(found)
            except Exception as e:
                print("ERROR: failed to load public key from cert found:", e)
                return 8
        else:
            print("WARNING: no cert in certdir matched fingerprint. Signature verification skipped.")
    else:
        # no cert provided
        pass

    sig_verified = None
    if sig_b64:
        if signer_pubkey is None:
            print("Signature present in receipt, but no signer cert provided. To verify signature, pass --cert or --certdir.")
            sig_verified = False
        else:
            # message the signer signed: the code that generated receipts signed the base64 hash string bytes
            message_bytes = (receipt.get("transcript_hash") or "").encode("utf-8")
            try:
                ok = verify_signature_with_pubkey(signer_pubkey, message_bytes, sig_b64)
                sig_verified = bool(ok)
            except InvalidSignature:
                sig_verified = False
            except Exception as e:
                print("ERROR: signature verification failure:", e)
                return 9
    else:
        sig_verified = None  # no signature present

    # print signature results
    if sig_verified is True:
        print("Signature verification: OK (using signer cert: {})".format(signer_cert_path))
    elif sig_verified is False:
        print("Signature verification: FAILED")
    else:
        print("Signature verification: not applicable (no signature or no cert provided)")

    # final decision
    all_ok = ok_hash and (sig_verified is not False)
    if all_ok:
        print("\nRESULT: Verification SUCCESS — transcript matches receipt and signature (if present) is OK.")
        return 0
    else:
        print("\nRESULT: Verification FAILED.")
        # verbose reasons
        if not ok_hash:
            print(" - transcript hash mismatch")
        if sig_verified is False:
            print(" - signature invalid")
        return 10

if __name__ == "__main__":
    rc = main()
    sys.exit(rc)
