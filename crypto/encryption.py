import json
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
KEY_SIZE = 32
NONCE_SIZE = 12
TAG_SIZE = 16
def generate_key() -> bytes:
    return AESGCM.generate_key(256)
def generate_nonce() -> bytes:
    return os.urandom(NONCE_SIZE)


def generate_message(
    plaintext: str,
    key: bytes,
    sender_id: str,
    sequence_number: int
) -> EncryptionEnvelope:

    if not isinstance(plaintext, str):
        raise TypeError("Plaintext must be a string")

    if not isinstance(key, bytes) or len(key) != KEY_SIZE:
        raise ValueError("Invalid AES-256 key")

   # if aad is not None and not isinstance(aad, bytes):
        raise TypeError("AAD must be bytes or None")

    nonce = generate_nonce()
    aad = serialize_aad(sender_id, sequence_number)
    plaintext_bytes = plaintext.encode("utf-8")

    aes = AESGCM(key)

    encrypted_data = aes.encrypt(nonce, plaintext_bytes, aad)

    ciphertext = encrypted_data[:-TAG_SIZE]
    tag = encrypted_data[-TAG_SIZE:]

    return EncryptionEnvelope(
        nonce=nonce,
        ciphertext=ciphertext,
        tag=tag
    )

def serialize_aad(sender_id: str, sequence_number: int) -> bytes:
   if not isinstance(sender_id, str) or not sender_id.strip():
    raise ValueError("Invalid sender ID")


   if type(sequence_number) is not int or sequence_number < 0:
    raise ValueError("Invalid sequence number")
   aad_data = {
       "sequence_number": sequence_number,
       "sender_id": sender_id
   }
   return json.dumps(
       aad_data,
       sort_keys=True,
       separators=(",", ":")
   ).encode("utf-8")




from dataclasses import dataclass

@dataclass(frozen=True)
class EncryptionEnvelope:
    """Stores AES-GCM output as nonce, ciphertext, and authentication tag."""
    nonce: bytes
    ciphertext: bytes
    tag: bytes


