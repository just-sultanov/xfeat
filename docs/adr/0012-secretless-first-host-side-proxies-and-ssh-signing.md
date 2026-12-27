# ADR-0012: Secretless-First, host-side microVM topology and signing-only SSH

- Status: Accepted
- Date: 2026-12-26
- Deciders: XFeat architecture (initial baseline)

## Context

Agents inside sandboxes are exposed to prompt injection and must never see raw credentials. Secrets therefore need a storage layer (`SecretBackend`) and a delivery layer where egress proxying, Git push control and SSH commit signing happen outside the guest on the worker host. Inside microVMs, guest `127.0.0.1` is not the host, so access must use `vsock`/`virtio-serial` or a per-sandbox host-gateway IP. A raw `ssh-agent` inside the sandbox acts as a signing oracle that signs arbitrary hashes and cannot verify commit authorship; `tmpfs_fallback` in the sandbox would expose keys and is forbidden. HashiCorp Vault (BSL 1.1) was rejected for embedding because of its license, but may be attached as an external `SecretBackend`.

## Decision

Egress Proxy, Git gateway and SSH Signing Proxy operate **strictly on the host outside the sandbox**, access from the microVM is through `vsock`/`virtio-serial` or the host-gateway IP (never the guest's `127.0.0.1`); `ssh_signing_proxy` uses a separate signing-only key and signs only the `SSHSIG` namespace `git`; `SecretBackend` (`PgEnvelope` → `OpenBao`), `fnox` for dev/Local Node.

## Consequences

- `PgEnvelopeSecretBackend` is the baseline (`AES-256-GCM` DEK per record, external KEK, per-table AAD), OpenBao (MPL-2.0) is the Enterprise/Production backend with dynamic JIT secrets and Transit Engine, and `fnox` (MIT) serves local development and `personal_local` nodes.
- Egress Proxy uses one dedicated listener per `(run_id, binding_id)` bound to `(run_id, binding_id, fencing_token, peer identity)`, pins resolved IPs, checks DNS on every new connection, re-validates after DNS TTL, rejects redirects and non-global IPv4/IPv6 (including mapped, NAT64, 6to4, Teredo), and validates host TLS SNI/Host/certificate. `base_url_rewrite` is preferred; `ephemeral_ca_mitm` is optional.
- The Git gateway validates the exact refname, fast-forward, rejects push options/tags/notes/deletes and performs authenticated push with `--force-with-lease`; commit author/committer identity comes from trusted server-side policy, and parent/ref/branch/fencing checks precede signing.
- The SSH signing proxy holds a dedicated bot key that is signing-only in `allowed_signers` (unusable for SSH authentication), accepts only commit objects, verifies author and committer, and signs with `SSHSIG` namespace `git`.
- Protocol coverage for proxying and the `personal_local` trust model (corporate secrets are never delivered to the laptop) remain risks; on `personal_local` only personal credentials such as user PATs via `fnox`/OS Keychain are allowed.

## References

- Spec §0 "Key architectural decisions" summary table (Secret storage and delivery)
- Spec §8.2 (worker and sandbox isolation), §8.3 (two-layer secret architecture, `personal_local` trust model, microVM network topology, SSH signing proxy), §15.2 items 6-7 (Git signing, secrets and egress)
- Spec §13 (alternatives: HashiCorp Vault, `tmpfs_fallback`)
- Related ADRs: ADR-0009, ADR-0010, ADR-0014
