#!/usr/bin/env python3
"""
utils/protocol.py

Message dataclasses and socket framing helpers for SecureChat.

Provides:
- dataclasses: RegistrationRequest, LoginRequest, ChatMessage, SessionReceipt
- to_json()/from_json() helpers that encode binary fields with base64
- framing helpers: encode_frame(obj)->bytes, decode_frame_bytes(stream)->dict
  where frames are length-prefixed with 4-byte big-endian length followed by JSON bytes.

Usage:
  - socket.sendall(encode_frame(obj))
  - data = recv_exact(sock, 4); n = int.from_bytes(data, "big"); payload = recv_exact(sock, n)
  - obj = json.loads(payload)
"""

from __future__ import annotations
from dataclasses import dataclass, asdict, field
from typing import Optional, Any, Dict
import json
import base64
import io

# -------------------------
# Helpers for base64-encoding bytes in JSON
# -------------------------
def b64_encode(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def b64_decode(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))


# -------------------------
# Dataclasses (protocol messages)
# -------------------------
@dataclass
class RegistrationRequest:
    username: str
    email: str
    cert_pem: Optional[str] = None  # PEM of client cert (text)
    pubkey_bytes_b64: Optional[str] = None  # base64 of ephemeral DH public bytes
    # metadata optional
    meta: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)

    @staticmethod
    def from_dict(d: dict) -> "RegistrationRequest":
        return RegistrationRequest(
            username=d["username"],
            email=d["email"],
            cert_pem=d.get("cert_pem"),
            pubkey_bytes_b64=d.get("pubkey_bytes_b64"),
            meta=d.get("meta", {}),
        )


@dataclass
class LoginRequest:
    username: str
    auth_blob_b64: Optional[str] = None  # signed auth blob (base64)
    cert_pem: Optional[str] = None

    def to_dict(self) -> dict:
        return asdict(self)

    @staticmethod
    def from_dict(d: dict) -> "LoginRequest":
        return LoginRequest(username=d["username"], auth_blob_b64=d.get("auth_blob_b64"), cert_pem=d.get("cert_pem"))


@dataclass
class ChatMessage:
    session_id: str
    seq_no: int
    direction: str  # 'SENT' | 'RECV'
    ciphertext_b64: str
    signature_b64: str
    timestamp: str  # ISO format
    peer_fingerprint: Optional[str] = None

    def to_dict(self) -> dict:
        return asdict(self)

    @staticmethod
    def from_dict(d: dict) -> "ChatMessage":
        return ChatMessage(
            session_id=d["session_id"],
            seq_no=d["seq_no"],
            direction=d["direction"],
            ciphertext_b64=d["ciphertext_b64"],
            signature_b64=d["signature_b64"],
            timestamp=d["timestamp"],
            peer_fingerprint=d.get("peer_fingerprint"),
        )


@dataclass
class SessionReceipt:
    session_id: str
    transcript_hash_b64: str
    signer_cert_pem: str
    signature_b64: str
    timestamp: str

    def to_dict(self) -> dict:
        return asdict(self)

    @staticmethod
    def from_dict(d: dict) -> "SessionReceipt":
        return SessionReceipt(
            session_id=d["session_id"],
            transcript_hash_b64=d["transcript_hash_b64"],
            signer_cert_pem=d["signer_cert_pem"],
            signature_b64=d["signature_b64"],
            timestamp=d["timestamp"],
        )


# -------------------------
# Framing helpers (length-prefixed JSON)
# -------------------------
def encode_frame(obj: Any) -> bytes:
    """
    Convert dataclass or dict to JSON bytes and return 4-byte-bigendian-length || payload.
    Accepts:
      - dataclass with to_dict()
      - dict
    """
    if hasattr(obj, "to_dict"):
        payload_obj = obj.to_dict()
    elif isinstance(obj, dict):
        payload_obj = obj
    else:
        raise TypeError("obj must be dataclass or dict")

    payload = json.dumps(payload_obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    length = len(payload)
    return length.to_bytes(4, "big") + payload


def decode_frame_bytes(stream: io.BufferedReader) -> Dict:
    """
    Read a frame from a stream-like object that supports read(n).
    Returns the parsed JSON object (dict).
    Raises EOFError if stream ends prematurely.
    """
    # read 4 bytes length
    length_bytes = stream.read(4)
    if not length_bytes or len(length_bytes) < 4:
        raise EOFError("unexpected EOF while reading frame length")
    n = int.from_bytes(length_bytes, "big")
    payload = stream.read(n)
    if not payload or len(payload) < n:
        raise EOFError("unexpected EOF while reading payload")
    return json.loads(payload.decode("utf-8"))


# convenience functions for sockets (these require a socket object)
def send_frame_sock(sock, obj: Any):
    """
    Send encoded frame via socket (blocking).
    """
    data = encode_frame(obj)
    sock.sendall(data)


def recv_exact(sock, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("socket closed while reading")
        buf.extend(chunk)
    return bytes(buf)


def recv_frame_sock(sock) -> Dict:
    """
    Receive one frame from a socket; returns parsed JSON (dict).
    """
    length_bytes = recv_exact(sock, 4)
    n = int.from_bytes(length_bytes, "big")
    payload = recv_exact(sock, n)
    return json.loads(payload.decode("utf-8"))
