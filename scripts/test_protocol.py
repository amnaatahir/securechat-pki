#!/usr/bin/env python3
"""
Simple unit test for protocol encode/decode logic using an in-memory bytes buffer.
Run with: python -m scripts.test_protocol
"""

import io
from utils.protocol import ChatMessage, encode_frame, decode_frame_bytes

# create a ChatMessage
m = ChatMessage(
    session_id="s1",
    seq_no=1,
    direction="SENT",
    ciphertext_b64="ZmFrZWNpcGhlcg==",
    signature_b64="ZmFrZXNpZw==",
    timestamp="2025-11-13T00:00:00Z",
    peer_fingerprint="AA:BB:CC"
)

# encode frame and write into buffer
frame = encode_frame(m)
buf = io.BytesIO()
buf.write(frame)
buf.seek(0)

# decode from buffer
obj = decode_frame_bytes(buf)
assert obj["session_id"] == "s1"
assert obj["seq_no"] == 1
assert obj["ciphertext_b64"] == "ZmFrZWNpcGhlcg=="

print("Protocol framing test passed")
