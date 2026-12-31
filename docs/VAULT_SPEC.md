# XOAN Vault Specification (Draft v0.1)

- **Status:** Draft — open for review before Phase 2B implementation
- **Target:** Phase 2 C++17 CLI (`xoan.exe` / desktop builds)
- **Last updated:** 2026-12-31
- **Discussion & feedback:** https://github.com/SarahModi/XOAN/discussions

This document defines the on-disk format, key hierarchy, memory boundaries, and security limits for XOAN's optional offline encrypted vault before any cryptographic implementation begins.

---

## 1. Scope & Non-Goals

**In scope (Phase 2):**
- Local-first, single-user encrypted vault file (`.xoan`) managed by the C++17 CLI.
- Importing triaged credentials alongside normal password entries.
- Encrypted plain-text quick-secrets scratchpad entries (for temporary API keys, tokens, or recovery codes without auto-capitalization or rich formatting).
- Upgrading passphrase generation from Phase 1's compact demo list to the EFF Large Diceware wordlist.

**Out of scope:**
- **XOAN Web (`docs/`):** Remains stateless, in-memory triage only. JavaScript strings are immutable and garbage-collected, so explicit memory zeroing and vault storage stay in the native C++ build for now.
- **No cloud sync, telemetry, or external APIs.**
- **No automated site password changers.**
- **No custom cryptographic primitives:** Phase 2B uses a vetted library (planned: **libsodium**).

---

## 2. Cryptographic Primitives & Key Hierarchy

| Role | Primitive | Parameters / Notes |
| --- | --- | --- |
| KDF | **Argon2id** (`argon2id13`) | Floor: OWASP baseline `m = 47104 KiB` (46 MiB), `t = 1`, `p = 1`. Planned default to benchmark locally: `m = 65536 KiB` (64 MiB), `t = 2`–`3`, `p = 1` (targeting ~0.5–1.0 s unlock on typical desktop hardware). Output: 32-byte key. |
| Salt | CSPRNG (`randombytes_buf`) | 16 bytes (128 bits), generated fresh at vault creation and on every master-password change. |
| AEAD Cipher | **XChaCha20-Poly1305-IETF** | 32-byte (256-bit) key, 24-byte (192-bit) random nonce, 16-byte (128-bit) Poly1305 authentication tag. Safe with random nonces per write. |

### Two-Key Envelope Wrapping (KEK / DEK)
1. **Master Password → KEK:** Argon2id derives a 32-byte Key-Encryption Key (KEK) from the master password and `kdf_salt`.
2. **Random DEK:** Vault creation generates a random 32-byte Data-Encryption Key (DEK) used strictly to encrypt the vault payload.
3. **Wrapping:** The KEK encrypts (wraps) the DEK with XChaCha20-Poly1305-IETF and stores it in the header (`wrapped_dek`).
4. **Why separate them:** Changing the master password or raising Argon2id cost parameters later only derives a new KEK with a fresh salt/nonce and re-wraps the DEK—without re-encrypting the full payload.

*(Note: `libsodium`'s `crypto_pwhash` API uses `p = 1`; the `parallelism` field is still stored in the header for forward compatibility.)*

---

## 3. Binary File Format (`.xoan`)

All multi-byte integers are **little-endian**. Total fixed header size before the encrypted payload is **148 bytes**.

| Offset (bytes) | Size | Field | Type / Value |
| --- | --- | --- | --- |
| `0..3` | 4 | `magic` | ASCII `"XOAN"` (`0x58 0x4F 0x41 0x4E`) |
| `4..5` | 2 | `format_version` | `uint16_le` — `1` |
| `6` | 1 | `kdf_id` | `uint8` — `1` (`Argon2id13`) |
| `7` | 1 | `cipher_id` | `uint8` — `1` (`XChaCha20-Poly1305-IETF`) |
| `8..23` | 16 | `vault_