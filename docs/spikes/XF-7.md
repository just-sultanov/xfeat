# XF-7 — Safe Git materialization, host-side Git gateway and signing-only SSH Proxy spike

## Question and gate

- Issue: [#7](https://github.com/just-sultanov/xfeat/issues/7) (`XF-7`).
- Gate: Block 0 start gate; blocks Block 1 together with `XF-5` and `XF-6`, and blocks `XF-14`.
- Owning revision-7 controls: no `R7-*` row in [Review controls](../reference/review-controls.md) names `XF-7`. Related normative requirements read for this spike:
  - [review-r7 §15.2 item 6](../reference/review-r7.md) — **Git signing:** the signing proxy forms the commit author/committer from the trusted server-side identity/policy, not from guest-controlled fields; parent/ref/branch/fencing checks precede signing and push; a mismatch refuses without signing.
  - [review-r7 §15.3](../reference/review-r7.md) — Secrets/Git acceptance suite: signing identity spoof, malicious path/symlink/submodules/LFS, protected refs and tag policy.
  - [ADR-0012](../adr/0012-secretless-first-host-side-proxies-and-ssh-signing.md) — Git gateway and SSH Signing Proxy run strictly on the host outside the sandbox; the signing-only bot key is restricted to `SSHSIG` namespace `git` and is not usable for SSH authentication; a raw `ssh-agent` oracle is prohibited.
  - [security.md §8.4](../architecture/security.md) and [orchestration.md §6.6](../architecture/orchestration.md) — safe materialization without host `git checkout` and without external filters/hooks, symlink-boundary checks, exact expected refname, fast-forward, `--force-with-lease`, rejection of push options/tags/notes/deletes, LFS SSRF filtering and credential stripping.
  - `R7-DOM-01` (single active fencing epoch and rejection of stale side effects) is owned by `XF-22`/`XF-23`/`XF-30`; this spike proves that stale fencing tokens cannot reach signing or publication in the Git/SSH prototype.
- DoD items covered here:
  - safe materialization without host `git checkout` (`git archive` + symlink boundary check);
  - host-side Git gateway (`is_ancestor` fast-forward, `--force-with-lease`, banned `push-option`/tags/notes/deletes, strict refname regex, LFS SSRF filter);
  - `gpg.ssh.program` stub over `vsock` (and the gVisor host Unix gateway) to a signing-only host proxy; author/committer and signing policy come from the host side; the key stays outside the guest; commit parent, target ref, fencing epoch and `ChangeSet` state are checked before signing;
  - `git` and `cargo test` pass in both gVisor and Kata sandboxes;
  - `git push` to `main`/tags, `push-option`, Git tag signing and an SSH `userauth` attempt are blocked; forged guest `author`/`committer`, wrong parent/ref and stale fencing epoch cannot lead to signing/publication.

## Environment

- Check date: 2026-12-28.
- Base commit: `e655a571d56ce1ff88616dec652599749b8f4ede` (`main` at task start; spike changes are in the same change as this record).
- Host: Ubuntu 22.04.5 LTS, Linux `6.8.0-163-generic` x86_64, non-root user, Docker `29.9.3`, host Git `2.34.1`, OpenSSH `8.9p1 Ubuntu-3ubuntu0.18`, containerd/ctr `2.4.2`.
- Toolchain from `rust-toolchain.toml` / `mise.toml`: Rust `1.100.1` (used for the final predecessor sandbox spike run and static musl builds), `zig 0.17.1`; the `x86_64-unknown-linux-musl` Rust target is installed by the task if missing.
- New crate dependencies pinned by `Cargo.lock`: `tar 0.4.46` (`filetime 0.2.30`, `xattr 1.7.0`), `tempfile 3.27.0` (tests), and in `xfeat-secrets`: `ed25519-dalek 2.2.0`, `sha2 0.10.9`.
- Pinned sandbox artifacts verified by SHA-256 in the guest/Kata sandbox suite (`mise run test:system:git-sandbox`, migrated from the historical predecessor spike task; same pins as `XF-5`):
  - gVisor `release-20261228.0` (`gvisor-x86_64.tar.zstd`) — SHA-256 `aa9c5deff6f0c112ebccf9342ecf595a875e4a94fc576ae723cdec42a627834d`; `runsc version release-20261228.0`;
  - Kata Containers `4.5.0` (`kata-go-static-4.5.0-amd64.tar.zst`) — SHA-256 `f4159b24c3057f8426f4054cec3cd3721aa6b050b0ca836a3f2e3bf64f213dcf`; `kata-runtime 4.5.0` commit `9320643bebdd1a668e3924dca2763521047f418c`;
  - privileged Kata lab image `debian:13-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979`.
- Test boundaries:
  - the sandbox rootfs is a minimal glibc+musl rootfs built from the host Git `2.34.1`/`/bin/sh`/glibc plus static musl `XF-7` binaries; production guest images and full toolchains remain for `XF-30`/`XF-51`;
  - Git push tests use local bare repositories and generated commits signed by a deterministic test bot seed (`[7; 32]`), never a real key or credential;
  - the signing key is an in-memory host `BotSigningKey`; no private key is placed in the rootfs or guest environment;
  - Kata uses the privileged Docker lab with `/dev/kvm`, `/dev/vhost-vsock`, `/dev/fuse`, host `containerd`/`ctr` and `--shm-size=4g`, as in `XF-5`; the host user cannot access `/dev/vhost-vsock` directly.
- Host limitation: at spike time, `mise` reported `cargo:sqlx-cli@0.9.1 (missing)` and its auto-install failed on that host without `pkg-config`/OpenSSL headers. The original spike was run with the then-current spike task and `--skip-tools`; the canonical setup command remains `mise run setup`. For the same reason the check suite components were validated locally with `mise run --skip-tools rust:check`, `mise run --skip-tools lint`, `fnox check --all` and `fnox exec -- docker compose -f deploy/docker-compose.dev.yml config --quiet` (the outer `mise run check` also attempts the missing `sqlx-cli` install through its nested `mise run`). The host-side suites are now Docker-free `mise run test:integration -- -p xfeat-secrets` and `mise run test:integration -- -p xfeat-git`, and the guest/Kata sandbox suite is `mise run test:system:git-sandbox`.

## Reproduction

From the repository root, the migrated host-side suites are Docker-free and need no extra environment:

```bash
mise run test:integration -- -p xfeat-secrets
mise run test:integration -- -p xfeat-git
mise run check
```

The guest/Kata sandbox suite, `mise run test:system:git-sandbox`, runs on Linux x86_64 with Docker, host `/usr/bin/containerd` and `/usr/bin/ctr`, `git`, `ssh-keygen`, `curl`, `zig`, `zstd`, `python3`, `cargo`, `rustup`, `sha256sum`, `tar`, `install`, `awk`, `id`, `timeout`, `mise`, and `/dev/kvm`, `/dev/vhost-vsock` and `/dev/fuse` available. It checks those prerequisites up front, generates unique work directory `target/system-tests/git-sandbox-<token>` and container `xfeat-system-git-sandbox-<token>-kata` names, builds static musl guest binaries and test binaries, builds a minimal rootfs, then runs the compiled `git_sandbox` system test binary in gVisor and in the privileged Kata lab container:

```bash
mise exec -- cargo build --locked -p xfeat-git --target x86_64-unknown-linux-musl --bin xf7-git-gateway-hook --bin xf7-sandbox-test
mise exec -- cargo build --locked -p xfeat-secrets --target x86_64-unknown-linux-musl --bin xf7-gpg-ssh-stub
# compile xf7-vsock-client / xf7-vsock-bridge with mise exec -- zig cc -target x86_64-linux-musl -static -Os
# locate and install the xfeat-git lib, gateway and git_sandbox test binaries
(cd target/system-tests/git-sandbox-<token> && bin/git-sandbox-test gvisor_ --nocapture)
docker run ... /work/bin/git-sandbox-test kata_ --nocapture
```

Current re-execution of `mise run test:system:git-sandbox` is `[REQUIRES VERIFICATION]`: the evidence excerpts below are historical output from the original spike run, not a fresh run of the migrated suite, and a supported privileged Linux x86_64 host with the prerequisites above is required.

The implementation lives in:

- [`crates/xfeat-git`](../../crates/xfeat-git): `materialize.rs`, `branch.rs`, `gateway.rs`, `lfs.rs`, the real `pre-receive` hook binary `xf7-git-gateway-hook`, and the guest sandbox driver `xf7-sandbox-test`;
- [`crates/xfeat-secrets/src/ssh_signing.rs`](../../crates/xfeat-secrets/src/ssh_signing.rs) and `src/bin/xf7-gpg-ssh-stub.rs`;
- [`crates/xfeat-git/tests/gateway.rs`](../../crates/xfeat-git/tests/gateway.rs), [`crates/xfeat-system-tests/tests/git_sandbox.rs`](../../crates/xfeat-system-tests/tests/git_sandbox.rs) and [`crates/xfeat-secrets/tests/ssh_signing.rs`](../../crates/xfeat-secrets/tests/ssh_signing.rs);
- [`crates/xfeat-git/guest/xf7_vsock_client.c`](../../crates/xfeat-git/guest/xf7_vsock_client.c) and `xf7_vsock_bridge.c` (static musl helpers for the Kata `vsock` transport).

The key output excerpts are below; they are preserved verbatim as historical evidence from the original spike run. The host-side suites are reproducible with `mise run test:integration -- -p xfeat-secrets` and `mise run test:integration -- -p xfeat-git`; the guest/Kata sandbox suite is `mise run test:system:git-sandbox`, whose current execution is `[REQUIRES VERIFICATION]` on a privileged Linux x86_64 host and is not claimed by the historical excerpts.

## Evidence

### 1. Safe materialization without host `git checkout`

`materialize_git_archive` runs `git archive --format=tar <commit>` (with `core.hooksPath=/dev/null`, `protocol.file.allow=never`, host global/system config disabled, and every configured repo filter driver's `smudge`/`clean`/`process` overridden to empty/`required=false`) and extracts the tar itself with strict checks. Evidence from the host tests and the sandbox-compiled lib tests:

- `materialize::tests::materializes_without_checkout_filters_or_hooks`: a repository with a custom `filter=evil` smudge/clean script and a `post-checkout` hook materializes successfully while neither the filter marker nor the hook marker is created; `git archive` is used, no `git checkout` runs.
- `materialize::tests::rejects_symlink_escaping_workspace_root`: a committed symlink `escape -> ../outside-secret` is rejected with `SymlinkEscapesRoot`, and the failed extraction cleans its destination directory.
- `materialize::tests::rejects_absolute_symlink_and_nested_symlink_entries`: an absolute symlink `/etc/passwd` is rejected; internal symlinks are allowed.
- `materialize::tests::rejects_archive_entries_through_symlinks_and_hardlinks`: an archive entry passing through a symlink path is rejected with `UnsafeArchiveEntry`; a hardlink entry is rejected as `UnsupportedArchiveEntry`. Absolute/`..` paths, special files and duplicate entries are rejected by the same extractor.
- `materialize::tests::refuses_non_empty_destination`: materialization refuses an existing destination.

The filter-disabling step is defense-in-depth beyond the pinned `filter.lfs.smudge=` config from the architecture text: Git `archive` would otherwise execute an arbitrary repository-configured smudge filter, so the implementation enumerates `filter.*` keys from the repository config and overrides them before archiving.

### 2. Host-side Git gateway with real `git push`

`gateway.rs` builds a real bare upstream, a gateway bare repository with a real `pre-receive` hook (`xf7-git-gateway-hook`), and a guest working repository, then pushes commits created/signed with the host bot key. Observed marker from the final run:

```text
xf7: gateway accepted signed fast-forward push OID=925698c463862c9b7197749c9d3613d96b2c81e9; blocked main/tags/notes/push-option/forged/wrong-parent/stale-fence/deletion/stale-lease
```

Concrete behavior proven by the test:

- **Accepted:** a signed commit descending from the task base, pushed to `refs/heads/agent/task-xf7/run-xf7/1/repo`, is validated by the hook (exact refname, strict `refs/heads/...` regex, no forbidden namespace, fast-forward via `git merge-base --is-ancestor`, trusted `author`/`committer`, valid `SSHSIG` signature from the bot public key, open `ChangeSet`, active fencing binding) and then published to the upstream bare repository with `git push --no-verify --force-with-lease=<ref>:<expected_upstream_oid>`. The upstream branch points at the new OID and contains the changed file.
- **Blocked `main`:** `git push` to `refs/heads/main` is rejected with `ref mapping mismatch` (expected ref `refs/heads/agent/...`).
- **Blocked tags/notes:** `refs/tags/v1` and `refs/notes/commits` are rejected as `protected or forbidden ref`; namespace checks cover `refs/tags/*`, `refs/notes/*`, pull/merge-request/remote/stash refs, plus strict rejection of `..`, `@{`, `.lock`, `//`, leading/trailing dots and shell metacharacters.
- **Blocked `push-option`:** a real `git push -o ci.skip` reaches the hook with `GIT_PUSH_OPTION_COUNT`/`GIT_PUSH_OPTION_0` and is rejected with `git push options are rejected`.
- **Blocked forged identity:** a commit with `Eve <eve@evil.invalid>` as author/committer, even when signed by the valid bot key, is rejected with `commit identity rejected`; the gateway compares both identities against the host allowlist before accepting publication.
- **Blocked wrong parent:** an orphan signed commit that does not descend from the task base is rejected as `non-fast-forward`.
- **Blocked stale fencing epoch:** `run_pre_receive_hook_for_peer` rejects a stale `fence-6` peer token with `BindingMismatch("fencing token")` before any upstream push; the upstream branch remains absent.
- **Blocked deletion after publication:** `git push :refs/heads/agent/...` is rejected with `branch deletion is rejected`, and the upstream branch is unchanged.
- **Blocked stale lease:** after moving the upstream branch and rewriting the gateway config with a stale `expected_upstream_oid`, the next valid signed fast-forward push fails in the upstream `--force-with-lease` step (`upstream push failed`) and leaves the upstream OID unchanged.
- **Closed `ChangeSet` / multiple refs:** unit tests reject a closed change set and multiple ref updates before publication.

The gateway uses Git's `receive-pack` quarantine environment for object isolation and validation; the hook removes `GIT_QUARANTINE_PATH` only for the upstream publishing command while retaining read access to the quarantined objects, so upstream ref updates are not blocked by the quarantine guard.

### 3. Signing-only SSH proxy and `gpg.ssh.program` stub

- **Real OpenSSH verification:** `sshsig_is_accepted_by_openssh_verify` generates an `SSHSIG` with `BotSigningKey` and verifies it with host `ssh-keygen -Y verify -f allowed_signers -I bot@xfeat -n git`; the signature is accepted. The format is the OpenSSH `SSHSIG` v1 blob (signed data: `SSHSIG` + namespace `git` + reserved + `sha512` + SHA-512(message); Ed25519 key `ssh-ed25519`; `allowed_signers` entry restricted with `namespaces="git"`).
- **Real `git commit -S` with the stub:** `git_commit_uses_gpg_ssh_program_stub_over_host_unix_gateway` configures `gpg.format=ssh` and `gpg.ssh.program=<xf7-gpg-ssh-stub>`, runs `git commit -S`, and the stub forwards the raw commit buffer to the host `SshSigningProxy` over a Unix socket. The commit contains `gpgsig -----BEGIN SSH SIGNATURE-----`; the stub's `-f` key argument is an opaque placeholder and no private key exists on the guest.
- **Trusted policy checks before signing:** unit tests prove the proxy rejects forged `author` and `committer` (`IdentityMismatch`), wrong target ref (`TargetRefMismatch`), wrong parent (`ParentMismatch`), stale fencing token (`BindingMismatch("fencing token")`), non-open `ChangeSet` (`ChangeSetNotOpen`), non-commit/tag objects (`NotCommitObject`) and objects that already carry a signature (`ExistingSignature`). All checks run before `BotSigningKey::sign_sshsig` is called.
- **Tag signing blocked:** `git tag -s v1 -m tag` invokes the same stub; the host proxy rejects the non-commit/tag payload (`only Git commit objects can be signed`). The test asserts that no `SSHSIG` signature is embedded in the tag object. Note: with Git `2.34.1`, a failed `gpg.ssh.program` can leave an **unsigned** tag behind with exit status 0; the security property is that the signature was refused and the tag is unsigned, and the gateway separately blocks `refs/tags/*`. This is recorded as a Git-version finding.
- **SSH `userauth` blocked:** `ssh_userauth_attempt_on_signing_stream_is_blocked` sends an SSH banner/userauth-like byte stream to the signing proxy stream; it fails with `SSH userauth and non-signing requests are blocked` and returns no signature. The protocol accepts only the typed `XFSIGN1` commit-signing request frame.

### 4. LFS SSRF filter and credential stripping

Unit tests in `lfs.rs` prove:

- `https://cdn.example/...` resolves through the strict `xfeat-secrets::resolve_and_pin` (`is_global`) filter and pins `93.184.216.34:443`;
- `169.254.169.254`, `127.0.0.1`, `10.0.0.5`, `::ffff:127.0.0.1`, `fc00::1` answers are rejected as `LfsSsrfBlocked` before any dial;
- non-HTTPS, userinfo (`user:pass@`), invalid ports and whitespace paths are rejected;
- request headers keep `Authorization` only when the `href` origin equals the configured Git origin host/port; third-party LFS object hosts receive no Git credentials;
- every `3xx` LFS response is rejected as `LfsRedirectBlocked` without following.

### 5. Both sandboxes: gVisor and Kata

The sandbox test driver runs real Git `commit -S` through the signing stub, attempts a signed tag, and runs the compiled musl `cargo test` binaries for `xfeat-git` lib and `gateway` inside each sandbox. Evidence excerpts from the final log:

**gVisor (`runsc --network=none --host-uds=open`, read-only rootfs, `--host-uds` isolated hostdir):**

```text
xf7: sandbox git_version=git version 2.34.1 signed_commit=844dd654a972fe4a16f1a0bd9a54894a7e0d4091 gpgsig=true
xf7: sandbox tag_signing_blocked=true signed_tag=false tag_exit=0
...
test result: ok. 16 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
xf7: sandbox cargo_tests_passed=true
xf7: gvisor_signing_outcomes=[true, false]
```

The host signing proxy observed two guest connections: the first returned a valid signature, the second (tag) was refused with `only Git commit objects can be signed`.

**Kata Containers (`microvm`, read-only rootfs, host `AF_VSOCK` bridge with guest CID check):**

```text
xf7: kata_sandbox cid=1165200599 port=5007
xf7: sandbox git_version=git version 2.34.1 signed_commit=310613b769228269c33c144535c5fe7b4394a2e4 gpgsig=true
xf7: sandbox tag_signing_blocked=true signed_tag=false tag_exit=0
...
xf7: vsock_bridge port=5007 expected_cid=1165200599 listening=true
xf7: vsock_bridge accept=1 peer_cid=1165200599 expected_cid=1165200599 -> ALLOWED
xf7: vsock_bridge accept=2 peer_cid=1165200599 expected_cid=1165200599 -> ALLOWED
xf7: vsock_bridge done accepts=2 failures=0
xf7: kata_signing_outcomes=[true, false]
test result: ok. 16 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
xf7: sandbox cargo_tests_passed=true
```

The Kata bridge checks `sockaddr_vm.svm_cid == expected_cid` on every `accept()` and prints `ALLOWED` only for the matching guest CID; the guest stub connects through `AF_VSOCK` to `VMADDR_CID_HOST`. The host proxy observed one valid commit signature and one rejected tag request (`[true, false]`).

## Outcome

**go** for the `XF-7` prototype and DoD:

- Safe materialization without host `git checkout` or external filters/hooks works and rejects escaping/absolute symlinks and unsafe archive entries.
- The host-side Git gateway accepts a signed fast-forward push to the exact expected branch and blocks pushes to `main`/tags/notes, `push-option`, forged identities, wrong parents, stale fencing, deletion and stale-lease races.
- The signing-only SSH proxy produces OpenSSH-compatible `SSHSIG` signatures in namespace `git`, refuses tags/forged identities/wrong parent/ref/fence/closed `ChangeSet`/SSH userauth before key use, and the `gpg.ssh.program` stub works in real Git commits in both sandboxes.
- LFS `href` validation applies strict global-IP filtering, rejects redirects and strips Git credentials on third-party hosts.
- Both gVisor and Kata sandboxes run `git` and the compiled `cargo test` suites successfully.

Restrictions and remaining `[REQUIRES VERIFICATION]` items:

- Production host transport lifecycle (per-run/per-binding listeners, socket/vsock rotation and cleanup, gVisor peer-credential enforcement beyond the per-sandbox mount isolation, multi-tenant listener binding) remains for `XF-27`/`XF-30`/`XF-51`.
- The sandbox `git` binary is the host Ubuntu Git `2.34.1` copied into a minimal rootfs; production guest images/digests and full `xfeat-worker` packaging remain for `XF-30`/`XF-51`. The Git 2.34 tag-signing exit-status quirk was observed and recorded above; signed tag objects are never produced.
- The gateway prototype validates through real `git receive-pack` quarantine + `merge-base`/`rev-list` and publishes with `--force-with-lease`; explicit pack-bomb limits (`max_pack_mb`, `max_objects`, `git index-pack --strict`), pkt-line fuzzing, authenticated remote credentials, per-branch serialization beyond the prototype lock, and full project policy integration remain for `XF-27` and `XF-34`.
- The LFS prototype covers URL/SSRF policy, credential stripping and redirect rejection at the policy/header level; the production LFS HTTP batch/object client, DNS TTL re-validation, explicit `internal_egress_allowlist`/`platform_egress_denylist` interaction and tests against a real LFS server remain for `XF-27`/`XF-34`.
- Bot key management/rotation, HSM/secret backend storage and audit integration remain for `XF-27`/`XF-55`.

No ADR decision or normative requirement changed in this spike: ADR-0012, ADR-0009 and the revision-7 Git/SSH contracts remain accepted as written.

## Clearance records

No brand, domain, or package clearance is part of `XF-7`.
