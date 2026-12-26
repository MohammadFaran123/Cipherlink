
# CipherLink — Threat Model

**Version:** 1.0  
**Scope:** Local Alice/Bob encrypted messaging prototype  
**Encryption:** AES-256-GCM

## 1. System Overview

CipherLink allows Alice to encrypt a message and send it
to Bob through an untrusted relay.

Alice and Bob hold the generated test key.
The relay never receives the encryption key or plaintext.

## 2. Protected Assets

| Asset | Security requirement |
|---|---|
| Plaintext | Confidentiality |
| AES key | Secrecy |
| Ciphertext | Integrity |
| Authentication tag | Authenticity verification |
| Nonce | Uniqueness under the same key |
| Sequence number | Replay protection |
| Relay service | Availability |

## 3. Attacker Capabilities

An attacker may:
- Intercept network traffic.
- Read transmitted ciphertext and metadata.
- Modify ciphertext, tag or metadata.
- Inject fabricated messages.
- Replay previously captured messages.
- Delay or drop messages.
- Attempt denial-of-service attacks.

Initial assumptions:
- Alice and Bob endpoints are not compromised.
- AES-GCM and the cryptographic library are trusted.
- Endpoint operating systems are trusted.

## 4. Trust Boundaries

Alice and Bob are trusted cryptographic endpoints.

The network and relay are untrusted.

The relay may forward or temporarily store encrypted
messages, but must never possess:
- Plaintext
- Encryption keys

## 5. Communication Flow

```mermaid
flowchart TD
    A[Alice creates plaintext]
    B[AES-256-GCM encryption]
    C[Nonce + Ciphertext + Tag + AAD]
    D[Untrusted Relay]
    E[Bob receives packet]
    F[Validate packet structure]
    G[Check replay state]
    H[Verify authentication and decrypt]
    I[Release plaintext]
    X[Reject message]

    A --> B --> C --> D --> E --> F
    F -->|Invalid| X
    F -->|Valid| G
    G -->|Replay| X
    G -->|New message| H
    H -->|Authentication failure| X
    H -->|Success| I
```

## 6. Risks and Mitigations

| Risk | Mitigation |
|---|---|
| Network interception | AES-256-GCM |
| Ciphertext modification | Authentication tag |
| Replay attack | Sequence numbers and replay tracking |
| Key theft | Endpoint-only key ownership |
| Nonce reuse | Unique nonce policy and key rotation |
| Plaintext leakage | Prohibit plaintext logging |
| Key leakage | Prohibit key logging |
| Denial of service | Rate limits and message-size limits |
| Traffic analysis | Minimize exposed metadata and avoid unnecessary metadata logging |

## 7. Cryptographic Design Decisions

- Key length: 32 bytes (AES-256).
- Nonce length: 12 bytes.
- Authentication tag: 16 bytes.
- AAD: sender ID, receiver ID and sequence number.
- AAD serialization must be deterministic.
- Nonces must never repeat under the same key.
- Authentication must succeed before plaintext is released.

## 8. Key Ownership

The local prototype uses a generated test key.

Alice and Bob configurations hold the key.
The relay must never receive or store it.

Secure key distribution is outside the initial prototype scope.

## 9. Logging Policy

Never log:
- Plaintext messages.
- Encryption keys.
- Sensitive cryptographic material.

Safe operational metadata may include message IDs,
timestamps and authentication failure counts, subject
to privacy requirements.

## 10. Known Limitations

- AES-GCM does not independently prevent replay.
- A shared key does not prove individual sender identity.
- Endpoint compromise can expose plaintext and keys.
- Encryption alone cannot prevent denial-of-service attacks.
- Production key distribution and rotation require further design.
- Encryption does not hide message timing, size or communication patterns.

## 11. Python Cryptography API

CipherLink uses the AESGCM class from
cryptography.hazmat.primitives.ciphers.aead.

- generate_key(bit_length=256) generates a secure AES key.
- encrypt(nonce, data, associated_data) returns ciphertext
  with a 16-byte authentication tag appended.
- decrypt(nonce, data, associated_data) verifies authentication
  and returns plaintext only on success.
- InvalidTag is raised when authentication fails.
- The same AAD must be supplied during encryption and decryption.
- A nonce must never be reused with the same key.

## 12. NIST GCM Security Guidance

Reference: NIST SP 800-38D.

- GCM recommends 96-bit (12-byte) IVs.
- An IV must not repeat under the same encryption key.
- IV reuse can compromise confidentiality and authentication.
- NIST describes deterministic and random-based IV construction.
- CipherLink's local prototype uses random 12-byte nonces.
- Random generation reduces collision risk but does not guarantee uniqueness.
- Production deployment requires a documented per-key nonce management
  and key-rotation strategy.
- Nonce management must account for process restarts and concurrent
  encryption operations.

  ## 13. Final Security Design Decisions

### AAD Serialization
AAD contains:
- Protocol version: 1 byte
- Sender ID: length-prefixed UTF-8
- Receiver ID: length-prefixed UTF-8
- Sequence number: 8-byte unsigned big-endian integer

Both endpoints must use identical deterministic serialization.

### Nonce Policy
- Prototype uses random 12-byte nonces.
- A nonce must never repeat under the same key.
- Production requires a robust per-key nonce management strategy.

### Replay Protection
- Receiver maintains accepted sequence-number state.
- Duplicate or previously accepted messages are rejected.
- Replay state must be updated safely to prevent concurrent acceptance.

### Key Ownership
- Alice and Bob endpoint configurations hold the shared test key.
- Relay never receives the key.
- Secure key distribution is outside prototype scope.

### Identity Limitation
- A shared symmetric key does not independently establish
  which endpoint created a message.
- Sender identity requires additional authentication design.