#!/usr/bin/env python3
"""
utils/aes_crypto.py

AES-128-CBC encryption helpers with PKCS7 padding.
Exports:
 - aes_encrypt(plaintext_bytes, key_bytes) -> iv||ciphertext
 - aes_decrypt(iv_ciphertext_bytes, key_bytes) -> plaintext_bytes
"""

import os
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

BLOCK_SIZE = 128  # bits for PKCS7 (AES block size)


def aes_encrypt(plaintext: bytes, key: bytes) -> bytes:
    """
    Encrypts plaintext using AES-128-CBC.
    Returns iv||ciphertext (raw bytes).
    """
    iv = os.urandom(16)

    # PKCS7 padding
    padder = padding.PKCS7(BLOCK_SIZE).padder()
    padded = padder.update(plaintext) + padder.finalize()

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ct = encryptor.update(padded) + encryptor.finalize()

    return iv + ct


def aes_decrypt(iv_ciphertext: bytes, key: bytes) -> bytes:
    """
    Decrypt iv||ciphertext using AES-128-CBC.
    Returns plaintext bytes.
    """
    iv = iv_ciphertext[:16]
    ct = iv_ciphertext[16:]

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    padded = decryptor.update(ct) + decryptor.finalize()

    # remove PKCS7 padding
    unpadder = padding.PKCS7(BLOCK_SIZE).unpadder()
    plaintext = unpadder.update(padded) + unpadder.finalize()

    return plaintext
