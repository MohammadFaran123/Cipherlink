
from dataclasses import replace

import pytest
from cryptography.exceptions import InvalidTag

from crypto.encryption import (
    generate_key,
    generate_nonce,
    generate_message,
    decrypt_message,
    serialize_aad,
    KEY_SIZE,
    NONCE_SIZE,
    TAG_SIZE,
)


def test_key_generation():
    key = generate_key()

    assert isinstance(key, bytes)
    assert len(key) == KEY_SIZE


def test_nonce_generation():
    nonce = generate_nonce()

    assert isinstance(nonce, bytes)
    assert len(nonce) == NONCE_SIZE


def test_encryption_round_trip():
    key = generate_key()
    plaintext = "Hello Bob"

    envelope = generate_message(
        plaintext,
        key,
        "Alice",
        15
    )

    recovered_message = decrypt_message(
        key,
        envelope,
        "Alice",
        15
    )

    assert recovered_message == plaintext


def test_encryption_envelope_fields():
    key = generate_key()

    envelope = generate_message(
        "Hello Bob",
        key,
        "Alice",
        15
    )

    assert isinstance(envelope.nonce, bytes)
    assert isinstance(envelope.ciphertext, bytes)
    assert isinstance(envelope.tag, bytes)

    assert len(envelope.nonce) == NONCE_SIZE
    assert len(envelope.tag) == TAG_SIZE


def test_nonce_changes_between_encryptions():
    key = generate_key()

    envelope1 = generate_message(
        "Hello Bob", key, "Alice", 15
    )

    envelope2 = generate_message(
        "Hello Bob", key, "Alice", 15
    )

    assert envelope1.nonce != envelope2.nonce


def test_wrong_key_rejected():
    key = generate_key()
    wrong_key = generate_key()

    envelope = generate_message(
        "Hello Bob", key, "Alice", 15
    )

    with pytest.raises(InvalidTag):
        decrypt_message(
            wrong_key,
            envelope,
            "Alice",
            15
        )


def test_ciphertext_tampering_rejected():
    key = generate_key()

    envelope = generate_message(
        "Hello Bob", key, "Alice", 15
    )

    modified_ciphertext = (
        bytes([envelope.ciphertext[0] ^ 1])
        + envelope.ciphertext[1:]
    )

    tampered_envelope = replace(
        envelope,
        ciphertext=modified_ciphertext
    )

    with pytest.raises(InvalidTag):
        decrypt_message(
            key,
            tampered_envelope,
            "Alice",
            15
        )


def test_authentication_tag_tampering_rejected():
    key = generate_key()

    envelope = generate_message(
        "Hello Bob", key, "Alice", 15
    )

    modified_tag = (
        bytes([envelope.tag[0] ^ 1])
        + envelope.tag[1:]
    )

    tampered_envelope = replace(
        envelope,
        tag=modified_tag
    )

    with pytest.raises(InvalidTag):
        decrypt_message(
            key,
            tampered_envelope,
            "Alice",
            15
        )


def test_wrong_sender_id_rejected():
    key = generate_key()

    envelope = generate_message(
        "Hello Bob", key, "Alice", 15
    )

    with pytest.raises(InvalidTag):
        decrypt_message(
            key,
            envelope,
            "Mallory",
            15
        )


def test_wrong_sequence_number_rejected():
    key = generate_key()

    envelope = generate_message(
        "Hello Bob", key, "Alice", 15
    )

    with pytest.raises(InvalidTag):
        decrypt_message(
            key,
            envelope,
            "Alice",
            16
        )
