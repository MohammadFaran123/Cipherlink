import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
KEY_SIZE = 32
NONCE_SIZE = 12
TAG_SIZE = 16
def generate_key() -> bytes:
    return AESGCM.generate_key(256)
def generate_nonce() -> bytes:
    return os.urandom(96)


def generate_message(
    plaintext: str,
    key: bytes,
    aad: bytes | None = None
) -> tuple[bytes, bytes, bytes]:

    if not isinstance(plaintext, str):
        raise TypeError("Plaintext must be a string")

    if not isinstance(key, bytes) or len(key) != KEY_SIZE:
        raise ValueError("Invalid AES-256 key")

    if aad is not None and not isinstance(aad, bytes):
        raise TypeError("AAD must be bytes or None")

    nonce = generate_nonce()

    plaintext_bytes = plaintext.encode("utf-8")

    aes = AESGCM(key)

    encrypted_data = aes.encrypt(nonce, plaintext_bytes, aad)

    ciphertext = encrypted_data[:-TAG_SIZE]
    tag = encrypted_data[-TAG_SIZE:]

    return nonce, ciphertext, tag
