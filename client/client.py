#!/usr/bin/env python3
"""
client/client.py — final with transcript logging and receipt exchange
"""

import os
import sys
import traceback
import base64
import json
import threading
import time
from pathlib import Path
from datetime import datetime
from dotenv import load_dotenv

from utils.transcript_logger import TranscriptLogger, compute_transcript_hash, save_receipt, fingerprint_hex


# ensure repo root on sys.path
REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from utils.protocol import recv_frame_sock, send_frame_sock
from cryptography import x509
from utils import cert_validator
from utils.dh_exchange import generate_x25519_keypair, load_public_bytes, derive_shared_key
from utils.aes_crypto import aes_encrypt, aes_decrypt
from utils.rsa_signer import load_private_key, sign_bytes, verify_signature
import socket

from utils.transcript_logger import TranscriptLogger, fingerprint_hex, compute_transcript_hash, save_receipt

# load .env
load_dotenv(REPO_ROOT / ".env")
SERVER_HOST = os.getenv("SERVER_HOST", "127.0.0.1")
SERVER_PORT = int(os.getenv("SERVER_PORT", "5000"))

CERTS_DIR = REPO_ROOT / "certs"
CLIENT_CERT_PATH = CERTS_DIR / "client_cert.pem"
CLIENT_KEY_PATH = CERTS_DIR / "client_key.pem"
CA_CERT_PATH = CERTS_DIR / "ca_cert.pem"

session_key = None
client_privkey = None
server_pubkey = None
server_cert = None
username_global = None
session_seqno = 1
seqno_lock = threading.Lock()
logger = None

def next_seqno():
    global session_seqno
    with seqno_lock:
        v = session_seqno
        session_seqno += 1
    return v

def utc_ts_ms():
    return int(time.time() * 1000)

def safe_print(*args, **kwargs):
    print(*args, **kwargs)

def load_pem_text(path: Path) -> str:
    return path.read_text(encoding="utf-8")

def send_chat_message(sock, plaintext_str: str):
    global session_key, client_privkey, username_global, logger, server_cert
    if session_key is None or client_privkey is None:
        safe_print("No session key or private key — cannot send.")
        return False
    try:
        payload_bytes = plaintext_str.encode("utf-8")
        iv_ct = aes_encrypt(payload_bytes, session_key)
        ct_b64 = base64.b64encode(iv_ct).decode("ascii")
        seq = next_seqno()
        ts = utc_ts_ms()
        digest_input = seq.to_bytes(8, "big") + ts.to_bytes(8, "big") + iv_ct
        sig = sign_bytes(client_privkey, digest_input)
        sig_b64 = base64.b64encode(sig).decode("ascii")
        msg = {"type":"CHAT","seq":seq,"ts":ts,"ct":ct_b64,"sig":sig_b64,"user":username_global or "<unknown>"}
        send_frame_sock(sock, msg)
        safe_print(f"-> Sent CHAT seq={seq} ts={ts}")
        try:
            if logger:
                logger.append("SENT", seq=seq, ts=ts, ct_b64=ct_b64, sig_b64=sig_b64, peer_fp=fingerprint_hex(server_cert))
        except Exception:
            safe_print("Warning: failed to append to transcript")
        return True
    except Exception as e:
        safe_print("Error sending chat:", e)
        return False

def receiver_loop(sock):
    global session_key, server_pubkey, logger
    try:
        while True:
            frame = recv_frame_sock(sock)
            if frame is None:
                safe_print("<- Connection closed by server")
                break
            if not isinstance(frame, dict):
                safe_print("<- Received non-dict frame:", frame)
                continue
            t = frame.get("type")
            if t == "CHAT":
                try:
                    seq = frame.get("seq")
                    ts = frame.get("ts")
                    ct_b64 = frame.get("ct")
                    sig_b64 = frame.get("sig")
                    user = frame.get("user", "<peer>")
                    iv_ct = base64.b64decode(ct_b64)
                    sig = base64.b64decode(sig_b64) if sig_b64 else b""
                    if server_pubkey is not None and sig:
                        digest_input = int(seq).to_bytes(8,"big") + int(ts).to_bytes(8,"big") + iv_ct
                        try:
                            if not verify_signature(server_pubkey, digest_input, sig):
                                safe_print("<- incoming server-signed message failed verification")
                                continue
                        except Exception:
                            safe_print("<- error verifying server signature")
                            continue
                    plain = aes_decrypt(iv_ct, session_key)
                    text = plain.decode("utf-8", errors="replace")
                    ts_dt = datetime.utcfromtimestamp(ts/1000.0).strftime("%Y-%m-%d %H:%M:%S")
                    safe_print(f"\n[{user} @ {ts_dt}] {text}\nYou: ", end="", flush=True)
                    try:
                        if logger:
                            logger.append("RECV", seq=seq, ts=ts, ct_b64=ct_b64, sig_b64=sig_b64, peer_fp=None)
                    except Exception:
                        pass
                except Exception as e:
                    safe_print("Failed to handle incoming CHAT:", e)
            elif t == "RECEIPT":
                # server's receipt arrived unexpectedly while running (store it)
                try:
                    r = frame.get("receipt")
                    if username_global:
                        save_receipt(r, username_global)
                        safe_print("[Receipt] Stored server receipt (early).")
                except Exception:
                    pass
            else:
                safe_print("<- Received frame:", frame)
    except Exception:
        safe_print("Receiver loop exception:")
        traceback.print_exc()

def perform_receipt_exchange_client(sock):
    """
    Compute transcript hash, sign it, exchange receipts with server,
    and save both receipts locally.
    Call once at client disconnect (after chat loop, before closing socket).
    """
    global logger, client_privkey, username_global, server_cert
    safe_print("[Receipt] Starting receipt exchange...")
    try:
        if not logger:
            safe_print("[Receipt] No transcript logger; skipping.")
            return

        # read full transcript text
        transcript_text = ""
        try:
            if logger and logger.path.exists():
                with open(logger.path, "r", encoding="utf-8") as fh:
                    transcript_text = fh.read()
        except Exception:
            transcript_text = ""

        transcript_hash_b64 = compute_transcript_hash(transcript_text)

        receipt_obj = {
            "username": username_global or "<unknown>",
            "peer": "client",
            "session_start": logger.session_ts,
            "session_end": int(time.time()),
            "transcript_hash": transcript_hash_b64,
            "cert_fingerprint": fingerprint_hex(server_cert) if server_cert else None,
            "signature": ""
        }

        # sign
        if client_privkey:
            sig = sign_bytes(client_privkey, transcript_hash_b64.encode("utf-8"))
            receipt_obj["signature"] = base64.b64encode(sig).decode("ascii")

        # 1) Try receive server receipt first (if server sends first)
        try:
            srv_rcv = recv_frame_sock(sock)
            if isinstance(srv_rcv, dict) and srv_rcv.get("type") == "RECEIPT":
                try:
                    save_receipt(srv_rcv["receipt"], username_global or "client")
                    safe_print("[Receipt] Received and stored server receipt (first).")
                except Exception as ex:
                    safe_print("[Receipt] Failed saving server receipt (first):", ex)
        except Exception:
            # server may be waiting for our receipt instead
            pass

        # 2) send our receipt
        try:
            send_frame_sock(sock, {"type": "RECEIPT", "receipt": receipt_obj})
            try:
                save_receipt(receipt_obj, username_global or "client")
                safe_print("[Receipt] Sent and stored client receipt.")
            except Exception as ex:
                safe_print("[Receipt] Failed saving client receipt:", ex)
        except Exception as e:
            safe_print("[Receipt] Failed sending client receipt:", e)

        # 3) Try receive server receipt again (if not received earlier)
        try:
            srv_rcv2 = recv_frame_sock(sock)
            if isinstance(srv_rcv2, dict) and srv_rcv2.get("type") == "RECEIPT":
                try:
                    save_receipt(srv_rcv2["receipt"], username_global or "client")
                    safe_print("[Receipt] Received and stored server receipt (late).")
                except Exception as ex:
                    safe_print("[Receipt] Failed saving server receipt (late):", ex)
        except Exception:
            pass

    except Exception as e:
        safe_print("Error generating/exchanging receipt:", e)
    safe_print("[Receipt] Receipt exchange complete.")


def run_client(server_host=SERVER_HOST, server_port=SERVER_PORT):
    global session_key, client_privkey, server_pubkey, username_global, logger, server_cert
    safe_print(f"Connecting to server {server_host}:{server_port} ...")
    try:
        with socket.create_connection((server_host, server_port), timeout=10) as sock:
            obj = recv_frame_sock(sock)
            if not isinstance(obj, dict) or obj.get("type") != "CERT":
                safe_print("Unexpected server response:", obj)
                return 1
            server_cert_pem = obj.get("cert_pem")
            try:
                server_cert = x509.load_pem_x509_certificate(server_cert_pem.encode("utf-8"))
            except Exception as e:
                safe_print("Failed to parse server cert:", e)
                return 2
            server_pubkey = server_cert.public_key()
            try:
                ca_cert = x509.load_pem_x509_certificate(open(CA_CERT_PATH, "rb").read())
            except Exception as e:
                safe_print("Cannot load CA cert:", e)
                return 3
            reasons = []
            if not cert_validator.is_cert_valid_now(server_cert):
                reasons.append("expired_or_not_yet_valid")
            if not cert_validator.verify_cert_signed_by_ca(server_cert, ca_cert):
                reasons.append("signature_or_issuer_mismatch")
            ok = (len(reasons) == 0)
            safe_print(f"Server cert validation ok={ok}, reasons={reasons}")
            if not ok:
                safe_print("Server certificate not trusted — aborting handshake.")
                send_frame_sock(sock, {"type":"ACK","ok":False,"reason":"client_reject_untrusted_server"})
                return 4
            if not CLIENT_CERT_PATH.exists():
                safe_print("Client cert missing:", CLIENT_CERT_PATH)
                return 5
            client_cert_pem = load_pem_text(CLIENT_CERT_PATH)
            send_frame_sock(sock, {"type":"CERT","cert_pem":client_cert_pem})
            safe_print("Sent client certificate to server")
            ack = recv_frame_sock(sock)
            safe_print("Received ACK from server:", ack)
            if not isinstance(ack, dict) or not ack.get("ok"):
                safe_print("Server rejected client cert:", ack)
                return 6
            client_privkey = None
            if CLIENT_KEY_PATH.exists():
                try:
                    client_privkey = load_private_key(str(CLIENT_KEY_PATH))
                except Exception as e:
                    safe_print("Warning: failed to load client private key for signing:", e)
                    client_privkey = None
            client_priv, client_pub_bytes = generate_x25519_keypair()
            client_pub_b64 = base64.b64encode(client_pub_bytes).decode("ascii")
            send_frame_sock(sock, {"type":"DH_INIT","pub_b64":client_pub_b64})
            safe_print("  -> Sent DH_INIT with client pub (base64)")
            resp = recv_frame_sock(sock)
            if not isinstance(resp, dict) or resp.get("type") != "DH_RESP":
                safe_print("Unexpected DH response:", resp)
                return 7
            server_pub_b64 = resp.get("pub_b64")
            enc_b64 = resp.get("enc_b64")
            if not server_pub_b64 or not enc_b64:
                safe_print("DH_RESP missing fields:", resp)
                return 7
            server_pub_bytes = base64.b64decode(server_pub_b64)
            server_pub = load_public_bytes(server_pub_bytes)
            shared_key = derive_shared_key(client_priv, server_pub, length=16)
            session_key = shared_key
            safe_print("  -> Derived session key (hex):", session_key.hex())
            enc = base64.b64decode(enc_b64)
            try:
                welcome = aes_decrypt(enc, session_key)
                safe_print("  <- Decrypted welcome message:", welcome.decode("utf-8", errors="replace"))
            except Exception as e:
                safe_print("  !! Failed to decrypt server message:", e)
                return 8
            safe_print("[+] DH exchange & encrypted control message successful")
            choice = input("Type 'r' to register, 'l' to login, anything else to start chat or quit: ").strip().lower()
            if choice == "r":
                username = input("username: ").strip()
                email = input("email: ").strip()
                password = input("password (will be sent encrypted): ").strip()
                reg_obj = {"username": username, "email": email, "password": password}
                reg_json = json.dumps(reg_obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                enc_payload = aes_encrypt(reg_json, session_key)
                enc_b64 = base64.b64encode(enc_payload).decode("ascii")
                send_frame_sock(sock, {"type":"REGISTER","payload_b64":enc_b64})
                safe_print("  -> Sent REGISTER frame (encrypted). Waiting for ACK...")
                ack = recv_frame_sock(sock)
                safe_print("  <- REGISTER ACK:", ack)
                if isinstance(ack, dict) and ack.get("ok") and "user" in ack:
                    username_global = ack.get("user")
            elif choice == "l":
                username = input("username: ").strip()
                password = input("password: ").strip()
                login_obj = {"username": username, "password": password}
                login_json = json.dumps(login_obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                enc_payload = aes_encrypt(login_json, session_key)
                enc_b64 = base64.b64encode(enc_payload).decode("ascii")
                send_frame_sock(sock, {"type":"LOGIN","payload_b64":enc_b64})
                safe_print("  -> Sent LOGIN frame (encrypted). Waiting for ACK...")
                ack = recv_frame_sock(sock)
                safe_print("  <- LOGIN ACK:", ack)
                if isinstance(ack, dict) and ack.get("ok") and "user" in ack:
                    username_global = ack.get("user")
            if username_global is None:
                username_global = input("Set your display username for chat (or press Enter to use 'you'): ").strip() or "you"
            logger = TranscriptLogger(username=username_global or "you", session_ts=int(time.time()))
            recv_thread = threading.Thread(target=receiver_loop, args=(sock,), daemon=True)
            recv_thread.start()
            safe_print("You can now send encrypted chat messages. Type 'exit' or 'quit' to leave.")
            try:
                while True:
                    text = input("You: ").rstrip("\n")
                    if text.lower() in ("exit", "quit"):
                        safe_print("Closing connection...")
                        break
                    if text.strip() == "":
                        continue
                    ok = send_chat_message(sock, text)
                    if not ok:
                        safe_print("Failed to send message.")
            except KeyboardInterrupt:
                safe_print("\nInterrupted by user, closing...")
            # perform receipt exchange BEFORE closing socket
            try:
                perform_receipt_exchange_client(sock)
            except Exception as e:
                safe_print("Receipt exchange error (client):", e)
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass
            try:
                sock.close()
            except Exception:
                pass
            return 0
    except Exception:
        traceback.print_exc()
        return 99

if __name__ == "__main__":
    rc = run_client()
    sys.exit(rc)
