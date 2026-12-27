# ADR-004: Authenticated stdlib secret envelope (HMAC-SHA256-CTR + Encrypt-then-MAC, HKDF)

- **Status:** Accepted
- **Date:** 2026-12-27
- **Context:** Secret Manager must encrypt secrets at rest without requiring third-party crypto in a zero-dependency local-first platform. Python stdlib lacks AES-GCM but provides HMAC-SHA256 and HKDF primitives.
- **Decision:** Generate 32-byte master key (env `HARNESS_NEXUS_MASTER_KEY` or `.nexus/master.key` mode 0600, never logged). Derive encryption key and MAC key via HKDF-SHA256 with distinct info labels. Encrypt with HMAC-SHA256 in counter mode as a PRF keystream (`keystream_i = HMAC(enc_key, nonce || counter_i)`), 16-byte random nonce per secret; authenticate `version || nonce || ciphertext` with HMAC-SHA256 (`tag`) using constant-time compare. Store nonce+ciphertext+tag base64. Temporary secrets carry TTL, one-time reveal, expiry purge; redaction filters registered secret values and common token patterns.
- **Consequences:** Encrypt-then-MAC with independent keys, random nonce, tamper detection; no external deps. Construction is custom (not NIST AEAD), so documented, unit/property-tested for tamper/roundtrip, and keys rotatable. If `cryptography` is later adopted, envelope can be upgraded with version prefix.
