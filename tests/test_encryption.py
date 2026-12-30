from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from crypto.encryption import (
    generate_key,
    generate_message,
    serialize_aad
)


def test_encryption_round_trip():

    # 1. Generate encryption key
    key = generate_key()

    # 2. Original message
    plaintext = "Hello Bob"

    # 3. Encrypt
    result = generate_message(
        plaintext,
        key,
        "Alice",
        15
    )

    # 4. Reconstruct ciphertext + tag
    encrypted_data = result.ciphertext + result.tag

    # 5. Reconstruct exactly the same AAD
    aad = serialize_aad("Alice", 15)

    # 6. Decrypt using library API
    aes = AESGCM(key)

    decrypted_bytes = aes.decrypt(
        result.nonce,
        encrypted_data,
        aad
    )

    # 7. Convert bytes back to string
    recovered_message = decrypted_bytes.decode("utf-8")

    # 8. Verify
    assert recovered_message == plaintext


def test_encryption_envelope_fields():

    key = generate_key()

    result = generate_message(
        "Hello Bob",
        key,
        "Alice",
        15
    )

    assert isinstance(result.nonce, bytes)
    assert isinstance(result.ciphertext, bytes)
    assert isinstance(result.tag, bytes)

    assert len(result.nonce) == 12
    assert len(result.tag) == 16


def test_nonce_changes_between_encryptions():

    key = generate_key()

    result1 = generate_message(
        "Hello Bob", key, "Alice", 15
    )

    result2 = generate_message(
        "Hello Bob", key, "Alice", 15
    )

    assert result1.nonce != result2.nonce
