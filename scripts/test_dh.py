#!/usr/bin/env python3
# Simple test for utils/dh_exchange.py

from utils.dh_exchange import generate_x25519_keypair, load_public_bytes, derive_shared_key, serialize_public_bytes

# Party A
priv_a, pub_a_bytes = generate_x25519_keypair()

# Party B
priv_b, pub_b_bytes = generate_x25519_keypair()

# Exchange (in real protocol you'd send bytes over TLS/control channel)
pub_a = load_public_bytes(pub_a_bytes)
pub_b = load_public_bytes(pub_b_bytes)

# Both derive
key_a = derive_shared_key(priv_a, pub_b, length=16)
key_b = derive_shared_key(priv_b, pub_a, length=16)

print("pub_a (hex):", pub_a_bytes.hex())
print("pub_b (hex):", pub_b_bytes.hex())
print("key_a:", key_a.hex())
print("key_b:", key_b.hex())
print("keys_equal:", key_a == key_b)
