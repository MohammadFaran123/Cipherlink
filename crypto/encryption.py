"""AES-256-GCM message encryption for CipherLink (educational prototype)."""

import json
import os
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_SIZE = 32    # bytes (AES-256)
NONCE_SIZE = 12  # bytes
TAG_SIZE = 16    # bytes


@dataclass(frozen=True)
class EncryptionEnvelope:
    """Stores AES-GCM output as nonce, ciphertext, and authentication tag."""

    nonce: bytes
    ciphertext: bytes
    tag: bytes


def generate_key() -> bytes:
    """Return a new random AES-256 key."""
    return AESGCM.generate_key(bit_length=256)


def generate_nonce() -> bytes:
    """Return a new random nonce. Never reuse one with the same key."""
    return os.urandom(NONCE_SIZE)


def serialize_aad(sender_id: str, sequence_number: int) -> bytes:
    """Encode the metadata that is authenticated but not encrypted."""
    if not isinstance(sender_id, str) or not sender_id.strip():
        raise ValueError("Invalid sender ID")

    if type(sequence_number) is not int or sequence_number < 0:
        raise ValueError("Invalid sequence number")

    aad_data = {
        "sender_id": sender_id,
        "sequence_number": sequence_number,
    }
    return json.dumps(
        aad_data,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def generate_message(
    plaintext: str,
    key: bytes,
    sender_id: str,
    sequence_number: int,
) -> EncryptionEnvelope:
    """Encrypt a message and bind it to its sender and sequence number."""
    if not isinstance(plaintext, str):
        raise TypeError("Plaintext must be a string")

    if not isinstance(key, bytes) or len(key) != KEY_SIZE:
        raise ValueError("Invalid AES-256 key")

    aad = serialize_aad(sender_id, sequence_number)
    nonce = generate_nonce()

    encrypted_data = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), aad)

    # The library appends the tag to the end of the ciphertext.
    return EncryptionEnvelope(
        nonce=nonce,
        ciphertext=encrypted_data[:-TAG_SIZE],
        tag=encrypted_data[-TAG_SIZE:],
    )


def decrypt_message(
    key: bytes,
    envelope: EncryptionEnvelope,
    sender_id: str,
    sequence_number: int,
) -> str:
    """Authenticate and decrypt a CipherLink message."""

    # 1. Validate AES-256 key
    if not isinstance(key, bytes) or len(key) != KEY_SIZE:
        raise ValueError("Invalid AES-256 key")

    # 2. Validate envelope structure
    if not isinstance(envelope, EncryptionEnvelope):
        raise TypeError("Invalid encryption envelope")

    # 3. Validate nonce
    if not isinstance(envelope.nonce, bytes):
        raise TypeError("Nonce must be bytes")

    if len(envelope.nonce) != NONCE_SIZE:
        raise ValueError("Invalid nonce length")

    # 4. Validate ciphertext
    if not isinstance(envelope.ciphertext, bytes):
        raise TypeError("Ciphertext must be bytes")

    # 5. Validate authentication tag
    if not isinstance(envelope.tag, bytes):
        raise TypeError("Authentication tag must be bytes")

    if len(envelope.tag) != TAG_SIZE:
        raise ValueError("Invalid authentication tag length")

    # 6. Reconstruct authenticated metadata
    aad = serialize_aad(sender_id, sequence_number)

    # 7. Reconstruct AES-GCM encrypted payload
    encrypted_data = envelope.ciphertext + envelope.tag

    # 8. Authenticate and decrypt
    plaintext = AESGCM(key).decrypt(
        envelope.nonce,
        encrypted_data,
        aad
    )

    return plaintext.decode("utf-8")
