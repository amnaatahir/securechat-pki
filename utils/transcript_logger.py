#!/usr/bin/env python3
"""
utils/transcript_logger.py

Append-only transcript logger for SecureChat.

- transcripts/{username}_session_{session_ts}.log
- append(...) writes a single JSON line atomically and durably.
- read() returns list of JSON objects (one per line).
- read_all() returns full file contents as text for hashing.
- compute_transcript_hash(...) and save_receipt(...) helpers included.
"""

from __future__ import annotations
import os
import json
import time
import hashlib
import base64
from pathlib import Path
from typing import Optional, Any, Dict

TRANSCRIPTS_DIR = Path("transcripts")
RECEIPT_DIR = Path(__file__).resolve().parents[1] / "receipts"
RECEIPT_DIR.mkdir(parents=True, exist_ok=True)

def ensure_transcripts_dir():
    TRANSCRIPTS_DIR.mkdir(parents=True, exist_ok=True)

def compute_transcript_hash(text: str) -> str:
    """Return base64-encoded SHA256 of the provided text (UTF-8)."""
    h = hashlib.sha256(text.encode("utf-8")).digest()
    return base64.b64encode(h).decode("ascii")

def save_receipt(receipt_obj: dict, username: str) -> Path:
    """Save receipt JSON to receipts/{username}_receipt_{ts}.json and return path."""
    ts = int(time.time())
    path = RECEIPT_DIR / f"{username}_receipt_{ts}.json"
    with open(path, "w", encoding="utf-8") as f:
        json.dump(receipt_obj, f, indent=2)
    return path

def fingerprint_hex(cert) -> Optional[str]:
    """
    Accepts a cryptography.x509.Certificate or bytes and returns a hex SHA-256 fingerprint
    as colon-separated uppercase pairs.
    Returns None if cert is None or on error.
    """
    if cert is None:
        return None
    try:
        from cryptography.hazmat.primitives import hashes
        if hasattr(cert, "fingerprint"):
            fp = cert.fingerprint(hashes.SHA256())
        else:
            from cryptography import x509
            if isinstance(cert, (bytes, bytearray)):
                c = x509.load_pem_x509_certificate(bytes(cert))
            else:
                return None
            fp = c.fingerprint(hashes.SHA256())
        return ":".join(f"{b:02X}" for b in fp)
    except Exception:
        return None

class TranscriptLogger:
    """
    Manage an append-only transcript file for a session.
    """

    def __init__(self, username: str, session_ts: Optional[int] = None):
        ensure_transcripts_dir()
        self.username = (username or "unknown").replace(" ", "_")
        self.session_ts = int(session_ts if session_ts is not None else time.time())
        fname = f"{self.username}_session_{self.session_ts}.log"
        self.path = TRANSCRIPTS_DIR / fname

    def _entry_dict(self,
                    direction: str,
                    seq: Optional[int],
                    ts: Optional[int],
                    ct_b64: Optional[str],
                    sig_b64: Optional[str],
                    peer_fp: Optional[str] = None,
                    extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        entry = {
            "direction": direction,
            "seq": seq,
            "ts": ts,
            "ct_b64": ct_b64,
            "sig_b64": sig_b64,
            "peer_fp": peer_fp
        }
        if extra:
            entry["extra"] = extra
        return entry

    def append(self,
               direction: str,
               seq: Optional[int],
               ts: Optional[int],
               ct_b64: Optional[str],
               sig_b64: Optional[str],
               peer_fp: Optional[str] = None,
               extra: Optional[Dict[str, Any]] = None) -> None:
        """
        Append a single JSON line atomically and durably.
        """
        entry = self._entry_dict(direction, seq, ts, ct_b64, sig_b64, peer_fp, extra)
        line = (json.dumps(entry, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")

        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT
        mode = 0o600
        fd = os.open(str(self.path), flags, mode)
        try:
            os.write(fd, line)
            try:
                os.fsync(fd)
            except Exception:
                pass
        finally:
            os.close(fd)

    def read(self):
        """Read file and return list of JSON objects (one per line)."""
        if not self.path.exists():
            return []
        out = []
        with open(self.path, "r", encoding="utf-8") as fh:
            for ln in fh:
                ln = ln.strip()
                if not ln:
                    continue
                try:
                    out.append(json.loads(ln))
                except Exception:
                    continue
        return out

    def read_all(self) -> str:
        """Return full transcript file as UTF-8 text (used for hashing receipts)."""
        if not self.path.exists():
            return ""
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                return f.read()
        except Exception:
            return ""

    def path_str(self) -> str:
        return str(self.path)

    def __repr__(self):
        return f"<TranscriptLogger {self.path}>"
