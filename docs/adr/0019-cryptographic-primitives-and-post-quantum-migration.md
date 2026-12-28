# ADR-0019: Cryptographic primitives and post-quantum migration path

- Status: Accepted
- Date: 2026-12-28
- Deciders: XFeat architecture (post-spike cryptography review)

## Context

The Block 0 spikes introduced concrete cryptographic choices before production crates exist: Ed25519 for the WORM Erasure Ledger manifests and the signing-only SSH proxy, HMAC-SHA256 for the signed PostgreSQL tenant context and S3 SigV4, SHA-256/SHA-512 for digests and checksums, ChaCha20-Poly1305 for per-subject S3 snapshots, `getrandom` for DEKs/nonces, and rustls for host-side egress TLS. The specification also fixes AES-256-GCM for `PgEnvelopeSecretBackend`, Argon2id for local passwords, Ed25519 for Run-Scoped JWTs, and TLS 1.3 for client/server and egress transports.

This review distinguishes three failure modes: (1) classically weak primitives that must not be used at all; (2) harvest-now-decrypt-later exposure of long-lived ciphertext on the network; and (3) future quantum forgery of signatures on long-lived audit and identity artifacts. Symmetric 256-bit AEADs, SHA-256/SHA-512, HMAC-SHA256 and Argon2id are not the weak link; asymmetric signatures and key exchange are. The XF-6 egress proxy used the `ring` rustls provider with `tls12` enabled, which negotiates TLS 1.2 and has no post-quantum key exchange; the production path must be stricter.

## Decision

### Baseline suites (v1.0)

- **Symmetric AEAD:** AES-256-GCM for `PgEnvelopeSecretBackend` per ADR-0012; ChaCha20-Poly1305 is an accepted 256-bit AEAD for worker snapshots/storage. Keys and nonces come from the OS CSPRNG (`getrandom` or equivalent); a nonce must never be reused under the same key.
- **Hashes and MACs:** SHA-256 and SHA-512 for integrity/checksums and deterministic IDs, HMAC-SHA256 for signed tenant context and existing webhook/S3 protocols, Argon2id for local passwords (at least 64 MiB memory, `t=3`, `p=1`, calibrated per deployment). These are approved for v1.0 and are not scheduled for replacement.
- **TLS:** all XFeat TLS endpoints and host-side egress connections use TLS 1.3 only. Production `xfeat-server` and `xfeat-worker` use the rustls `aws-lc-rs` provider with the hybrid `X25519MLKEM768` key exchange preferred; the `ring` provider is limited to offline spike/test builds that cannot carry production TLS. TLS 1.2, static RSA key exchange, RC4, 3DES and renegotiation are prohibited.
- **Signatures (v1.0 baseline):** Ed25519 remains the production baseline for Run-Scoped JWTs, WORM audit/Erasure Ledger manifests and the SSH signing bot key until the algorithm-agile migration below is implemented. MD5, SHA-1, RSA PKCS#1 v1.5 and non-standard signature constructions are prohibited for new XFeat-owned artifacts. Existing transitive dependency uses (for example `md-5` in `Cargo.lock`) are tracked by dependency audit and do not authorize a new XFeat protocol.
- **Randomness:** all keys, tokens, nonces and salts come from OS CSPRNG (`getrandom`/`getrandom`-backed crates). The spike's direct `/dev/urandom` read is prototype-only; production key generation must be portable across Linux/macOS/Windows.

### Migration path

1. **TLS key exchange (immediate, production):** prefer hybrid `X25519MLKEM768` with `rustls` `aws-lc-rs` (rustls also exposes a `prefer-post-quantum` feature) so recorded traffic is protected against future decryption by a quantum adversary. Classical certificate signatures remain the PKI constraint; ephemeral per-run CAs remain short-lived.
2. **Long-lived audit and Erasure Ledger signatures (v1.0 format, v1.x migration):** every signed artifact carries an explicit algorithm/version identifier (`signature_algorithm`, key id) from the first production version. New manifests are dual-verifiable: Ed25519 stays for v1.0 compatibility, and a hybrid Ed25519 + ML-DSA-65 (FIPS 204) signature is added when the RustCrypto `ml-dsa` implementation and the KMS/OpenBao signing path are production-qualified. Verification accepts the recorded algorithm, rejects unknown algorithms, and verifies every present signature. Old manifests remain verifiable with Ed25519.
3. **Run-Scoped JWT (v1.x):** keep Ed25519 for v1.0 but require `alg`/`kid` agility and a verification allowlist so the signer can move to ML-DSA-65 or a hybrid JWS when the JOSE ecosystem supports it; short TTL and fencing-bound claims limit exposure in the interim.
4. **SSH commit signing (ecosystem-gated):** `SSHSIG` must stay verifiable by upstream OpenSSH (`ssh-keygen -Y verify`); do not invent a non-interoperable PQ signature encoding. Track OpenSSH ML-DSA/hybrid key and `SSHSIG` support, rotate bot keys, and migrate once an interoperable path exists.
5. **PKI and ephemeral CA certificates (follow-up):** migrate certificate signatures from ECDSA P-256 to ML-DSA when the TLS/WebPKI and `webpki` ecosystem supports them; until then hybrid KEX protects confidentiality and per-run CA lifetimes limit signature exposure.

Nothing in this ADR changes the erasure, WORM, fencing or privacy invariants; it adds algorithm agility and explicit migration obligations.

## Consequences

- The `ring`-based rustls prototype is not release-qualified for production egress TLS until switched to `aws-lc-rs` with hybrid KEX; packaging/CI must verify `aws-lc-rs` build support on Linux, macOS and Windows.
- WORM/Erasure Ledger manifests, JWTs and SSH signing records need explicit algorithm/key-id fields and verification tests before new algorithms are enabled.
- Adding ML-DSA signatures increases manifest size and verification cost; dual-signing must be bounded and fail closed on unknown or invalid signatures.
- SHA-256/HMAC-SHA256/AES-256-GCM/ChaCha20-Poly1305/Argon2id stay unchanged in v1.0; no migration work is planned for symmetric primitives beyond CSPRNG and key/nonce discipline.

## References

- ADR-0002 (WORM audit hash chain and Ed25519 segments), ADR-0007 (Erasure Ledger), ADR-0012 (PgEnvelope AES-256-GCM and SSH signing), ADR-0016 (pinned toolchain)
- [Security architecture](../architecture/security.md) §8.1, §8.3
- Spec §8.3 (secrets, egress TLS 1.3, SSH signing), §8.5 (threat model)
- NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), RFC 10024 (`X25519MLKEM768`)
- Block 0 spikes `XF-6`, `XF-7`, `XF-9` (algorithm usage inventory)
