# ADR-0018: macOS microVM runtime for `xfeat-worker` — `libkrun` via `krunkit`

- Status: Accepted
- Date: 2026-12-28
- Deciders: XFeat architecture (`XF-13` spike)

## Context

ADR-0009 requires a macOS microVM driver behind `SandboxDriver` with isolation tier `microvm`, selected in the independent Block 0 spike `XF-13` (open question Q3). The candidate drivers were `libkrun` via `krunkit`, Docker Sandboxes `sbx`, and Podman microVM. The spike measured first-launch UX, non-global IP blocking, `vsock` isolation, cold-start time, and operation without administrator rights on macOS 27.3.1 arm64:

- `libkrun` via `krunkit` starts a microVM in 271–288 ms, needs no daemon or account, runs as UID 501 without `sudo`, attaches no NIC (guest has only `lo`), and maps only explicitly configured per-VM `vsock` Unix sockets.
- Docker Sandboxes `sbx` requires a Docker account sign-in before creating local sandboxes (`sbx ls`/`sbx create` return `not signed in to Docker`), uses a separate `sandboxd` daemon, and does not expose the isolation needed for a self-contained `personal_local` worker.
- Podman `6.2.1` `podman machine --provider libkrun` took 11.357 s to start a machine, gives the guest `eth0` with `host.containers.internal` reaching a host loopback listener, shares host directories via `virtio-fs`, and hosts containers sharing a kernel instead of one microVM per run.

Full evidence and reproduction are in [docs/spikes/XF-13.md](../spikes/XF-13.md) and [evidence/XF-13/spike-run.log](../spikes/evidence/XF-13/spike-run.log).

## Decision

Use `libkrun` via `krunkit` as the macOS `SandboxDriver` for `XF-51`: runtime identifier `libkrun`, isolation tier `microvm`. Each run starts a separate microVM with a boot disk and a single per-run `vsock` proxy socket; the driver does not attach `virtio-net`. All egress, Git, and SSH traffic goes through host-side proxies over `vsock` (ADR-0012). The initial driver contract and `MacosKrunkitDriver` live in `crates/xfeat-sandbox`.

On macOS there is no host `AF_VSOCK` or `sockaddr_vm.svm_cid` check; the guest reports `local_cid = VMADDR_CID_ANY`. The host-side equivalent is a per-VM Unix socket path with restrictive permissions and explicit connection handling; the Linux `svm_cid == guest_cid` check remains for `XF-5`/Kata.

## Consequences

- `xfeat-worker` must package or depend on `krunkit` and `libkrun`/`libkrunfw` and build/publish a production guest image; packaging, signing, and auto-update are deferred to `XF-51`/`XF-58` (`[REQUIRES VERIFICATION]`).
- The worker host must create one private `vsock` socket per `(run_id, binding_id)`, enforce socket permissions, and terminate guest connections only on explicitly configured ports.
- `krunkit` is marked experimental upstream and needs binary compatibility checks on newer macOS releases; monitor its release cadence and keep `MacosKrunkitDriver` behind `SandboxDriver` so Plan B5 remains available.
- `XF-51` implements the production microVM lifecycle, resource limits, rootfs/workspace mounting, and host-side proxy integration; this ADR does not block Block 1.

## References

- Issue #13 (`XF-13`), [Spike evidence](../spikes/XF-13.md)
- Open question Q3 in [Open questions](../reference/open-questions.md)
- ADR-0009 (two-tier sandbox isolation), ADR-0012 (Secretless-First host-side topology), ADR-0013 (three-tier architecture)
- Plan B5 in [Roadmap](../planning/roadmap.md)
