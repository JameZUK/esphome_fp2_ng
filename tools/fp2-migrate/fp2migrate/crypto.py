"""AES-128-CBC with PKCS7 padding, as the stock firmware uses for pairing and
for payloads on the cloud dispatcher link (port 5050)."""

from __future__ import annotations

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .keys import SharedKeys


def encrypt(keys: SharedKeys, plaintext: bytes) -> bytes:
    padder = padding.PKCS7(128).padder()
    data = padder.update(plaintext) + padder.finalize()
    enc = Cipher(algorithms.AES(keys.key), modes.CBC(keys.iv)).encryptor()
    return enc.update(data) + enc.finalize()


def decrypt(keys: SharedKeys, ciphertext: bytes) -> bytes:
    if not ciphertext or len(ciphertext) % 16:
        raise ValueError("ciphertext length isn't a multiple of 16")
    dec = Cipher(algorithms.AES(keys.key), modes.CBC(keys.iv)).decryptor()
    data = dec.update(ciphertext) + dec.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    return unpadder.update(data) + unpadder.finalize()
