#!/usr/bin/env python3
"""
server/server.py — Bidirectional server + transcripts + admin console + receipts
"""

import os
import sys
import json
import base64
import socket
import threading
import traceback
from pathlib import Path
from datetime import datetime
from dotenv import load_dotenv
import time
from utils.transcript_logger import TranscriptLogger, fingerprint_hex, compute_transcript_hash, save_receipt


# ensure repo root on sys.path
REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from utils.protocol import send_frame_sock, recv_frame_sock
from utils import cert_validator
from utils.dh_exchange import generate_x25519_keypair, load_public_bytes, derive_shared_key
from utils.aes_crypto import aes_encrypt, aes_decrypt
from utils.rsa_signer import load_private_key, sign_bytes, verify_signature
from cryptography import x509

from utils.transcript_logger import TranscriptLogger, fingerprint_hex, compute_transcript_hash, save_receipt

# load .env
load_dotenv(REPO_ROOT / ".env")
SERVER_HOST = os.getenv("SERVER_HOST", "0.0.0.0")
SERVER_PORT = int(os.getenv("SERVER_PORT", "5000"))

CERTS_DIR = REPO_ROOT / "certs"
SERVER_CERT_PATH = CERTS_DIR / "server_cert.pem"
SERVER_KEY_PATH = CERTS_DIR / "server_key.pem"
CA_CERT_PATH = CERTS_DIR / "ca_cert.pem"

class Session:
    def __init__(self, conn, addr):
        self.conn = conn
        self.addr = addr
        self.client_cert = None
        self.session_key = None
        self.expected_seq = 1
        self.out_seq = 1
        self.username = None
        self.logger = None

sessions = []
sessions_lock = threading.Lock()

server_privkey = None
if SERVER_KEY_PATH.exists():
    try:
        server_privkey = load_private_key(str(SERVER_KEY_PATH))
    except Exception as e:
        print("Warning: could not load server private key for signing:", e)
        server_privkey = None
else:
    print("Warning: server private key not found at", SERVER_KEY_PATH)

print_lock = threading.Lock()
def safe_print(*args, **kwargs):
    with print_lock:
        print(*args, **kwargs)

def broadcast_chat(from_session: Session, plaintext_text: str):
    now_ms = int(time.time() * 1000)
    with sessions_lock:
        targets = [s for s in sessions if s is not from_session and s.session_key is not None]

    for sess in targets:
        try:
            seq = sess.out_seq
            ts = now_ms
            payload_bytes = plaintext_text.encode("utf-8")
            iv_ct = aes_encrypt(payload_bytes, sess.session_key)
            digest_input = int(seq).to_bytes(8, "big") + int(ts).to_bytes(8, "big") + iv_ct

            sig_b64 = ""
            if server_privkey is not None:
                sig = sign_bytes(server_privkey, digest_input)
                sig_b64 = base64.b64encode(sig).decode("ascii")

            ct_b64 = base64.b64encode(iv_ct).decode("ascii")
            msg = {
                "type": "CHAT",
                "seq": seq,
                "ts": ts,
                "ct": ct_b64,
                "sig": sig_b64,
                "user": (from_session.username if from_session else "<server>")
            }
            send_frame_sock(sess.conn, msg)
            try:
                if sess.logger:
                    sess.logger.append("SENT", seq=seq, ts=ts, ct_b64=ct_b64, sig_b64=sig_b64,
                                       peer_fp=fingerprint_hex(from_session.client_cert) if from_session else None)
            except Exception:
                pass
            sess.out_seq += 1
        except Exception as e:
            safe_print("Failed to broadcast to", sess.addr, ":", e)
            try:
                sess.conn.close()
            except Exception:
                pass
            with sessions_lock:
                try:
                    sessions.remove(sess)
                except Exception:
                    pass

def send_to_session(sess: Session, plaintext_text: str):
    if sess.session_key is None:
        return False
    try:
        seq = sess.out_seq
        ts = int(time.time() * 1000)
        iv_ct = aes_encrypt(plaintext_text.encode("utf-8"), sess.session_key)
        digest_input = int(seq).to_bytes(8, "big") + int(ts).to_bytes(8, "big") + iv_ct
        sig_b64 = ""
        if server_privkey is not None:
            sig = sign_bytes(server_privkey, digest_input)
            sig_b64 = base64.b64encode(sig).decode("ascii")
        ct_b64 = base64.b64encode(iv_ct).decode("ascii")
        msg = {"type":"CHAT","seq":seq,"ts":ts,"ct":ct_b64,"sig":sig_b64,"user":"<server>"}
        send_frame_sock(sess.conn, msg)
        if sess.logger:
            sess.logger.append("SENT", seq=seq, ts=ts, ct_b64=ct_b64, sig_b64=sig_b64, peer_fp=None)
        sess.out_seq += 1
        return True
    except Exception as e:
        safe_print("send_to_session error:", e)
        return False

def admin_console_thread():
    safe_print("[ADMIN] Admin console started. Type messages to broadcast.")
    try:
        while True:
            line = input()
            if line is None:
                continue
            text = line.strip()
            if not text:
                continue
            broadcast_chat(from_session=None, plaintext_text=f"[SERVER] {text}")
    except Exception as e:
        safe_print("[ADMIN] console exiting:", e)

def handle_client(conn, addr):
    session = Session(conn, addr)
    safe_print(f"[+] Connection from {addr}")
    with sessions_lock:
        sessions.append(session)

    try:
        if not SERVER_CERT_PATH.exists():
            safe_print("Server cert not found", SERVER_CERT_PATH)
            conn.close()
            with sessions_lock:
                sessions.remove(session)
            return
        server_cert_pem = SERVER_CERT_PATH.read_text(encoding="utf-8")
        send_frame_sock(conn, {"type": "CERT", "cert_pem": server_cert_pem})

        obj = recv_frame_sock(conn)
        if not isinstance(obj, dict) or obj.get("type") != "CERT":
            safe_print("Expected client CERT frame, got:", obj)
            conn.close()
            with sessions_lock:
                sessions.remove(session)
            return
        client_cert_pem = obj.get("cert_pem")
        try:
            client_cert = x509.load_pem_x509_certificate(client_cert_pem.encode("utf-8"))
        except Exception as e:
            safe_print("Failed to parse client cert:", e)
            send_frame_sock(conn, {"type": "ACK", "ok": False, "reasons": ["bad_cert_parse"]})
            conn.close()
            with sessions_lock:
                sessions.remove(session)
            return

        try:
            ca_cert = x509.load_pem_x509_certificate(open(CA_CERT_PATH, "rb").read())
        except Exception as e:
            safe_print("Cannot load CA cert:", e)
            send_frame_sock(conn, {"type": "ACK", "ok": False, "reasons": ["ca_missing"]})
            conn.close()
            with sessions_lock:
                sessions.remove(session)
            return

        reasons = []
        if not cert_validator.is_cert_valid_now(client_cert):
            reasons.append("expired_or_not_yet_valid")
        if not cert_validator.verify_cert_signed_by_ca(client_cert, ca_cert):
            reasons.append("signature_or_issuer_mismatch")
        ok = (len(reasons) == 0)
        send_frame_sock(conn, {"type": "ACK", "ok": ok, "reasons": reasons})
        safe_print(f"<- Client cert validation ok={ok}, reasons={reasons}")
        if not ok:
            conn.close()
            with sessions_lock:
                sessions.remove(session)
            return

        session.client_cert = client_cert

        dh_init = recv_frame_sock(conn)
        if not isinstance(dh_init, dict) or dh_init.get("type") != "DH_INIT":
            safe_print("Expected DH_INIT, got:", dh_init)
            conn.close()
            with sessions_lock:
                sessions.remove(session)
            return
        client_pub_b64 = dh_init.get("pub_b64")
        if not client_pub_b64:
            safe_print("DH_INIT missing pub")
            conn.close()
            with sessions_lock:
                sessions.remove(session)
            return

        client_pub_bytes = base64.b64decode(client_pub_b64)
        server_priv, server_pub_bytes = generate_x25519_keypair()
        peer_pub = load_public_bytes(client_pub_bytes)
        shared_key = derive_shared_key(server_priv, peer_pub, length=16)
        session.session_key = shared_key
        safe_print("-> Derived session key (hex):", shared_key.hex())

        welcome = b"Welcome to SecureChat (encrypted control message)"
        enc_payload = aes_encrypt(welcome, shared_key)
        resp = {
            "type": "DH_RESP",
            "pub_b64": base64.b64encode(server_pub_bytes).decode("ascii"),
            "enc_b64": base64.b64encode(enc_payload).decode("ascii")
        }
        send_frame_sock(conn, resp)
        safe_print("-> Sent DH_RESP with server pub and encrypted welcome")

        while True:
            frame = recv_frame_sock(conn)
            if frame is None:
                safe_print("<- client closed connection")
                break
            if not isinstance(frame, dict):
                safe_print("<- Received non-dict frame:", frame)
                continue

            ftype = frame.get("type")
            if ftype in ("REGISTER", "LOGIN"):
                payload_b64 = frame.get("payload_b64")
                if not payload_b64:
                    send_frame_sock(conn, {"type": f"{ftype}_ACK", "ok": False, "reason": "missing_payload"})
                    continue
                try:
                    enc = base64.b64decode(payload_b64)
                    data = aes_decrypt(enc, session.session_key)
                    obj = json.loads(data.decode("utf-8"))
                    if ftype == "REGISTER":
                        username = obj.get("username")
                        session.username = username
                        session.logger = TranscriptLogger(username=session.username or f"{addr[0]}_{addr[1]}", session_ts=int(time.time()))
                        send_frame_sock(conn, {"type": "REGISTER_ACK", "ok": True, "user": username})
                        safe_print(f"Registered user {username} from {addr}")
                    else:
                        username = obj.get("username")
                        session.username = username
                        session.logger = TranscriptLogger(username=session.username or f"{addr[0]}_{addr[1]}", session_ts=int(time.time()))
                        send_frame_sock(conn, {"type": "LOGIN_ACK", "ok": True, "user": username, "email": obj.get("email","")})
                        safe_print(f"LOGIN success for {username} from {addr}")
                    continue
                except Exception as e:
                    safe_print("Failed to decrypt/process control frame:", e)
                    send_frame_sock(conn, {"type": f"{ftype}_ACK", "ok": False, "reason": "decrypt_or_parse_failed"})
                    continue

            elif ftype == "CHAT":
                try:
                    seq = frame.get("seq")
                    ts = frame.get("ts")
                    ct_b64 = frame.get("ct")
                    sig_b64 = frame.get("sig")
                    if seq is None or ts is None or ct_b64 is None or sig_b64 is None:
                        safe_print("<- Malformed CHAT frame, missing fields")
                        continue

                    iv_ct = base64.b64decode(ct_b64)
                    sig = base64.b64decode(sig_b64) if sig_b64 else b""
                    digest_input = int(seq).to_bytes(8, "big") + int(ts).to_bytes(8, "big") + iv_ct

                    client_pubkey = session.client_cert.public_key()
                    ok_sig = verify_signature(client_pubkey, digest_input, sig)
                    if not ok_sig:
                        safe_print("<- CHAT signature verification FAILED (seq=%s) from %s" % (seq, addr))
                        continue

                    if int(seq) < session.expected_seq:
                        safe_print(f"<- CHAT replay or out-of-order (got {seq}, expected >= {session.expected_seq})")
                        continue
                    session.expected_seq = int(seq) + 1

                    plain = aes_decrypt(iv_ct, session.session_key)
                    text = plain.decode("utf-8", errors="replace")
                    tstr = datetime.utcfromtimestamp(int(ts)/1000.0).strftime("%Y-%m-%d %H:%M:%S")
                    safe_print(f"[CHAT] {session.username or '<client>'} @ {tstr}: {text}")

                    try:
                        if session.logger:
                            session.logger.append("RECV", seq=seq, ts=ts, ct_b64=ct_b64, sig_b64=sig_b64,
                                                  peer_fp=fingerprint_hex(session.client_cert))
                    except Exception:
                        pass

                    broadcast_chat(session, text)

                except Exception as e:
                    safe_print("Exception while handling CHAT:", e)
                    traceback.print_exc()
                    continue

            elif ftype == "RECEIPT":
                # client sent a receipt proactively (unlikely until disconnect) - save it
                try:
                    r = frame.get("receipt")
                    if session.username:
                        save_receipt(r, session.username)
                        safe_print(f"[=] Saved client receipt (early) for {session.username}")
                except Exception:
                    pass

            else:
                safe_print("<- Received frame:", frame)
                continue

    except Exception:
        safe_print("Exception in client handler:")
        traceback.print_exc()
    finally:
        # ---- Session Receipt Creation & Exchange ----
        try:
            if session.logger:
                transcript_text = session.logger.read_all()
                transcript_hash = compute_transcript_hash(transcript_text)

                receipt_obj = {
                    "username": session.username or "<unknown>",
                    "peer": "server",
                    "session_start": session.logger.session_ts,
                    "session_end": int(time.time()),
                    "transcript_hash": transcript_hash,
                    "cert_fingerprint": fingerprint_hex(session.client_cert),
                    "signature": ""
                }

                if server_privkey:
                    signature = sign_bytes(server_privkey, transcript_hash.encode("utf-8"))
                    receipt_obj["signature"] = base64.b64encode(signature).decode("ascii")

                # Try receive client's receipt first
                try:
                    client_rcv = recv_frame_sock(conn)
                    if isinstance(client_rcv, dict) and client_rcv.get("type") == "RECEIPT":
                        try:
                            save_receipt(client_rcv["receipt"], session.username or "unknown")
                            safe_print(f"[=] Stored client receipt for {session.username} (received first).")
                        except Exception:
                            pass
                except Exception:
                    pass

                # send server's receipt
                try:
                    send_frame_sock(conn, {"type": "RECEIPT", "receipt": receipt_obj})
                except Exception:
                    pass

                # Try receive client's receipt again (if not received earlier)
                try:
                    client_rcv2 = recv_frame_sock(conn)
                    if isinstance(client_rcv2, dict) and client_rcv2.get("type") == "RECEIPT":
                        try:
                            save_receipt(client_rcv2["receipt"], session.username or "unknown")
                            safe_print(f"[=] Stored client receipt for {session.username} (received late).")
                        except Exception:
                            pass
                except Exception:
                    pass

                # always save server receipt locally
                try:
                    save_receipt(receipt_obj, session.username or "unknown")
                    safe_print(f"[=] Stored server receipt for {session.username}")
                except Exception:
                    pass

        except Exception as e:
            safe_print("Receipt generation error:", e)

        # cleanup socket and remove session
        try:
            conn.close()
        except Exception:
            pass
        with sessions_lock:
            try:
                sessions.remove(session)
            except Exception:
                pass
        safe_print(f"[+] Finished session for {addr}, closed")


def start_server(host=SERVER_HOST, port=SERVER_PORT):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host, port))
    s.listen(10)
    safe_print(f"Starting SecureChat server on {host}:{port}")

    admin_thread = threading.Thread(target=admin_console_thread, daemon=True)
    admin_thread.start()

    try:
        while True:
            conn, addr = s.accept()
            t = threading.Thread(target=handle_client, args=(conn, addr), daemon=True)
            t.start()
    except KeyboardInterrupt:
        safe_print("Server shutting down")
    finally:
        s.close()

if __name__ == "__main__":
    start_server()
