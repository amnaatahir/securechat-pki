#!/usr/bin/env python3
# test AES utilities
from utils.dh_exchange import generate_x25519_keypair, load_public_bytes, derive_shared_key
from utils.aes_crypto import aes_encrypt, aes_decrypt

# derive a shared key
priv_a, pub_a = generate_x25519_keypair()
priv_b, pub_b = generate_x25519_keypair()
key_a = derive_shared_key(priv_a, load_public_bytes(pub_b), length=16)
key_b = derive_shared_key(priv_b, load_public_bytes(pub_a), length=16)
assert key_a == key_b

msg = b"Hello SecureChat! \xf0\x9f\x98\x8a"  # bytes message
iv_ct = aes_encrypt(msg, key_a)
pt = aes_decrypt(iv_ct, key_b)
print("Original:", msg)
print("Recovered:", pt)
print("Equal:", msg == pt)
