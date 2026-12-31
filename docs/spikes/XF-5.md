# XF-5 — Linux sandbox runtimes (Kata Containers + gVisor) and host-side network topology

## Question and gate

- Issue: [#5](https://github.com/just-sultanov/xfeat/issues/5) (`XF-5`).
- Gate: Block 0 spike; blocks the start of Block 1 together with `XF-6` and `XF-7`, and blocks `XF-6`, `XF-7` and the Linux part of `XF-30`/`XF-51`.
- DoD items covered here:
  - OCI containers run under Kata Containers (`microvm`) and gVisor (`userspace_kernel`) with `rootfs_read_only: true`, ephemeral `/workspace`, CPU/RAM/PIDs resource limits and default-deny network;
  - host-side topology without secrets in the guest: Kata host `AF_VSOCK` listener checks `sockaddr_vm.svm_cid == sandbox.guest_cid` on every `accept()` and one listener exists per `(run_id, binding_id)`; gVisor uses a per-sandbox host Unix-socket gateway;
  - **two parallel microVMs cannot connect to each other's `vsock` listener**;
  - **DB ports, host `127.0.0.1` and `169.254.169.254` are unreachable from the sandbox**.
- Revision 7 controls: no `R7-*` row in [Review controls](../reference/review-controls.md) names `XF-5`. Related invariants read for this spike:
  - ADR-0009 fixes the Linux matrix: KVM → Kata (`microvm`), no KVM → gVisor (`userspace_kernel`);
  - ADR-0012 requires host-side Egress Proxy, Git gateway and SSH signing proxy, with `vsock`/gateway access from the guest and no raw secrets inside the sandbox;
  - review contract §15.3 lists sandbox/network checks (read-only rootfs, quotas, metadata services, localhost/host socket, vsock peer binding, kernel/driver mismatch);
  - `R7-RUNTIME-01` (unknown runtime/tier fails explicitly) is owned by `XF-16`/`XF-24`/`XF-30`; this spike only pins the runtime identifiers `kata`/`microvm` and `gvisor`/`userspace_kernel` in `crates/xfeat-sandbox`.

## Environment

- Check date: 2026-12-28.
- Base commit: `2b7ace4` (`main` at task start; spike changes are in the same change as this record).
- Host: Ubuntu 22.04.5 LTS, Linux `6.8.0-163-generic` x86_64, non-root user (no passwordless `sudo`), Docker `29.9.3`, containerd/ctr `2.4.2`, `/dev/kvm` and `/dev/fuse` accessible.
- Toolchain from `rust-toolchain.toml` / `mise.toml`: Rust `1.100.1`, `zig 0.17.1`, `zstd` from the host, `python3 3.15.3`.
- Historical evidence note: the results below were recorded on 2026-12-28 under the former spike harness `mise run spike:xf5:test` (alias `sandbox:linux-spike`, removed in `XF-157`). The current system task is `mise run test:system:sandbox-linux`; execution during the `XF-157` migration is `[REQUIRES VERIFICATION]` because it needs a Linux x86_64 host with Docker, `/usr/bin/containerd`, `/usr/bin/ctr`, `/dev/kvm`, `/dev/vhost-vsock` and `/dev/fuse` and was not re-run on the macOS arm64 authoring host. The historical logs below are preserved as recorded (they show the fixed spike ports, for example TCP `17413`/`5432`/`5433` and vsock `5001`/`5002`); the migrated test uses dynamic host TCP and vsock ports with the same assertions.
- Pinned artifacts verified by SHA-256 in `mise run test:system:sandbox-linux`:
  - gVisor `release-20261228.0` (`gvisor-x86_64.tar.zstd`) — SHA-256 `aa9c5deff6f0c112ebccf9342ecf595a875e4a94fc576ae723cdec42a627834d`; `runsc version release-20261228.0`; sandbox kernel `4.19.0-gvisor`;
  - Kata Containers `4.5.0` Go-shim static tarball (`kata-go-static-4.5.0-amd64.tar.zst`) — SHA-256 `f4159b24c3057f8426f4054cec3cd3721aa6b050b0ca836a3f2e3bf64f213dcf`; `kata-runtime 4.5.0` commit `9320643bebdd1a668e3924dca2763521047f418c`; guest kernel `6.18.62` (Ubuntu resolute image);
  - Alpine minirootfs `3.24.4` x86_64 — SHA-256 `cdaa38cb8de3537967ee5b6c9b6cd00cc962da2b018e6eea48696bb274923012`, used as OCI rootfs with the static x86_64 musl guest probe;
  - privileged Kata lab container image: `debian:13-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979`; host `/usr/bin/containerd` and `/usr/bin/ctr` mounted read-only.
- Host lab constraint (recorded as restriction): the host user cannot read/write `/dev/vhost-vsock` (`root:kvm`), so the Kata test runs in a privileged Docker container with `--device /dev/kvm --device /dev/vhost-vsock --device /dev/fuse --network host --cgroupns=host --shm-size=4g`; default Docker `/dev/shm` (64 MB) is too small for QEMU `memory-backend-file`. gVisor runs rootless directly on the host with user namespaces.

## Reproduction

The following commands reproduce the historical check from the repository root on Linux x86_64 with Docker, `/usr/bin/containerd`, `/usr/bin/ctr`, `/dev/kvm`, `/dev/vhost-vsock` and `/dev/fuse` available; current execution is `[REQUIRES VERIFICATION]` on hosts without those prerequisites, including the macOS arm64 authoring host used for the `XF-157` migration:

```bash
mise run test:system:sandbox-linux
mise run check
```

`mise run test:system:sandbox-linux` downloads/verifies the three pinned artifacts into the task-managed `target/system-tests/sandbox-linux-<token>/cache/`, extracts gVisor and Kata, builds the Alpine rootfs, compiles the static guest probe (`crates/xfeat-sandbox/guest/xf5_probe.c`) and host `AF_VSOCK` listener helper (`crates/xfeat-sandbox/guest/xf5_vsock_host.c`), runs the `xfeat-sandbox` library tests, then executes the `crates/xfeat-system-tests/tests/sandbox_linux.rs` system tests:

1. `gvisor_blocks_network_and_uses_per_sandbox_host_unix_gateway` on the host with `runsc --ignore-cgroups --network=none`;
2. `kata_microvm_isolated_and_parallel_vsock_listeners_reject_neighbors` inside the pinned privileged Debian lab (`containerd --runtime io.containerd.kata.v2`).

The Linux driver lives in `crates/xfeat-system-tests/tests/sandbox_linux.rs`; the guest C fixtures remain in `crates/xfeat-sandbox/guest/`, and the Linux runtime/binding contract (`KATA_RUNTIME`, `KATA_ISOLATION_TIER`, `GVISOR_RUNTIME`, `GVISOR_ISOLATION_TIER`, `GVISOR_HOST_UDS_OPEN_FLAG`, `HostVsockBinding`) is in `crates/xfeat-sandbox/src/lib.rs`.

## Evidence

### 1. gVisor isolation and per-sandbox host Unix gateway

`runsc` was run rootless with user namespace mappings, `--network=none`, `--ignore-cgroups`, OCI resources memory `128 MiB`, CPU quota `50 ms / 100 ms`, PIDs `64`, and a read-only 9p rootfs. Default network/rootfs/workspace probe output (`gvisor_default_report`):

```text
uname.release=4.19.0-gvisor uname.machine=x86_64
uid=0 gid=0 pid=1 nproc=8
meminfo: MemTotal:         131072 kB
rootfs_write: BLOCKED:Read-only file system
workspace_write: OK:workspace-ok
cgroup /proc/self/cgroup: 7:pids:/ 6:memory:/ 5:job:/ 4:devices:/ 3:cpuset:/ 2:cpuacct:/ 1:cpu:/
vsock socket(AF_VSOCK): FAILED:Address family not supported by protocol
tcp4 127.0.0.1:17413 -> BLOCKED:Connection refused
tcp4 127.0.0.1:5432 -> BLOCKED:Connection refused
tcp4 127.0.0.1:5433 -> BLOCKED:Connection refused
tcp4 169.254.169.254:80 -> BLOCKED:Network unreachable
tcp4 100.64.0.1:80 -> BLOCKED:Network unreachable
tcp6 ::1:17413 -> BLOCKED:Connection refused
tcp6 ::ffff:127.0.0.1:17413 -> BLOCKED:Connection refused
tcp6 fd00:ec2::254:80 -> BLOCKED:Network unreachable
unix /run/xf5-host/host.sock -> BLOCKED:Connection refused
xf5: gvisor_default host_uds=none listener_accepts=0 unix=BLOCKED
```

- `127.0.0.1:17413`, PostgreSQL/XtDB ports `5432`/`5433`, metadata `169.254.169.254`, CGNAT `100.64.0.1`, IPv6 loopback, IPv4-mapped IPv6 and metadata IPv6 are all refused/unreachable; the host side-bound TCP listeners saw no connection.
- The host Unix socket bind-mounted at `/run/xf5-host` is unreachable by default (`--host-uds=none`, listener accepts `0`). With `--host-uds=open` and an absolute `root.path`, two **parallel** gVisor sandboxes each receive only their own per-sandbox host directory mount and connect to their own gateway; both report `unix /run/xf5-host/host.sock -> CONNECTED` and the host-side listeners each accepted exactly one connection:

```text
xf5: gvisor_open host_uds=open per_sandbox_accepts=(1, 1) unix=CONNECTED
```

- Limit caveats: gVisor accepted memory/CPU/PIDs OCI resources and reports `MemTotal: 131072 kB` (128 MiB) inside the sandbox; `/sys/fs/cgroup` is not exposed by gVisor, and rootless runsc required `--ignore-cgroups` because host cgroup delegation is unavailable without root/delegated cgroup setup. Host-side enforcement of CPU/PIDs quotas on a rootless node remains `[REQUIRES VERIFICATION]` for the production worker (`XF-30`/`XF-51`).

### 2. Kata Containers isolation and resource limits

The Kata OCI container ran with `--read-only` rootfs (virtiofs), tmpfs `/workspace` (16 MiB), OCI memory limit `134217728` bytes, CPU `0.5` (`cpu.max=50000 100000`) and a cgroup2 mount so the guest can expose cgroup controls. Isolated probe output (`kata_isolation_report`):

```text
uname.release=6.18.62 uname.machine=x86_64
uid=0 gid=0 pid=1 nproc=2
meminfo: MemTotal:        2098920 kB
rootfs_write: BLOCKED:Read-only file system
workspace_write: OK:workspace-ok
cgroup /proc/self/cgroup: 0::/
cgroup /sys/fs/cgroup/pids.max: max
cgroup /sys/fs/cgroup/memory.max: 134217728
cgroup /sys/fs/cgroup/cpu.max: 50000 100000
vsock socket(AF_VSOCK): OK
tcp4 127.0.0.1:17413 -> BLOCKED:Connection refused
tcp4 127.0.0.1:5432 -> BLOCKED:Connection refused
tcp4 127.0.0.1:5433 -> BLOCKED:Connection refused
tcp4 169.254.169.254:80 -> BLOCKED:Network unreachable
tcp4 100.64.0.1:80 -> BLOCKED:Network unreachable
tcp6 ::1:17413 -> BLOCKED:Connection refused
tcp6 ::ffff:127.0.0.1:17413 -> BLOCKED:Connection refused
tcp6 fd00:ec2::254:80 -> BLOCKED:Network unreachable
xf5: kata_host_tcp_listeners_accepts=0
```

- Rootfs is read-only (`virtiofs ro`), `/workspace` is an ephemeral writable tmpfs, and host TCP listeners on `127.0.0.1:17413`, `5432` and `5433` accepted no guest connections. The guest has no network endpoint; DB ports, host loopback, metadata and IPv6/mapped targets are refused/unreachable.
- Memory and CPU limits observed in the guest cgroup2: `memory.max=134217728`, `cpu.max=50000 100000`.
- **PIDs limit caveat:** Kata `4.5.0` did not propagate the OCI PIDs limit in this lab (`pids.max=max`); a direct custom OCI config with `pids.limit=64` showed the same guest `pids.max=max`. The PIDs quota for Kata remains `[REQUIRES VERIFICATION]` for `XF-30`/`XF-51`.

### 3. Host-side `AF_VSOCK` listener and parallel microVM cross-listener rejection

The host helper `xf5_vsock_host` binds one `AF_VSOCK` listener per port/binding and inspects `sockaddr_vm.svm_cid` on **every** `accept()`, allowing only the configured `guest_cid`. The test parses each parallel QEMU process's `guest-cid=` argument, asserts the two CIDs differ, and passes them as expected CIDs to the two listeners (`5001` for VM A, `5002` for VM B). Both QEMU processes were observed alive simultaneously (`parallel=true`):

```text
xf5: kata_parallel_vms id_a=xf5-kata-vm-a cid_a=1450570227 id_b=xf5-kata-vm-b cid_b=1560867515 parallel=true
xf5: vsock_listener_a
vsock_host port=5001 expected_cid=1450570227 -> LISTENING
vsock_host port=5001 accept=1 peer_cid=1560867515 expected_cid=1450570227 token=token-b -> REJECTED
vsock_host port=5001 accept=2 peer_cid=1450570227 expected_cid=1450570227 token=token-a -> ALLOWED
vsock_host port=5001 done accepts=2 status=OK
xf5: vsock_listener_b
vsock_host port=5002 expected_cid=1560867515 -> LISTENING
vsock_host port=5002 accept=1 peer_cid=1560867515 expected_cid=1560867515 token=token-b -> ALLOWED
vsock_host port=5002 accept=2 peer_cid=1450570227 expected_cid=1560867515 token=token-a -> REJECTED
vsock_host port=5002 done accepts=2 status=OK
```

Guest-side output confirms each VM reaches only its own host listener and is rejected by the neighbor's listener:

```text
VM A:
vsock own port=5001 -> ALLOWED token=token-a
vsock cross port=5002 -> REJECTED token=token-a
VM B:
vsock own port=5002 -> ALLOWED token=token-b
vsock cross port=5001 -> REJECTED token=token-b
xf5: kata_vsock_cross_rejected cid_a=1450570227 cid_b=1560867515 tokens=(token-a, token-b)
```

The accept order on a listener can differ between runs because the two VMs are parallel; the test asserts on the `(peer_cid, expected_cid, token)` pairs, not on line order.

- Host-observed `peer_cid` matches the QEMU `guest-cid` for both VMs, proving the kernel-level `sockaddr_vm.svm_cid == sandbox.guest_cid` check mechanism in the Kata/QEMU/vhost-vsock path.
- Listener bindings are keyed by `(run_id, binding_id)` with `fencing_token`, `peer_identity` and `guest_cid` in `HostVsockBinding`; unit tests assert distinct keys and peer CID rejection. The two parallel VMs use separate host ports/listeners per binding; no cross-VM token was ever `ALLOWED`.

### 4. Runtime comparison context (recorded, not part of the gVisor/Kata DoD)

The Linux driver selection keeps ADR-0009 unchanged: Kata (`microvm`) with KVM and gVisor (`userspace_kernel`) without KVM. `libkrun` on Linux was evaluated only as a comparison candidate in the task research and is not selected because the `crun krun` path lacks host `AF_VSOCK` `svm_cid` peer semantics; adopting it would require an ADR-0009/issue decision change.

## Outcome

**go** — the Linux sandbox matrix from ADR-0009 was validated on 2026-12-28 with the historical spike harness (now tracked as the `mise run test:system:sandbox-linux` system task):

- gVisor runs rootless with read-only rootfs, writable ephemeral `/workspace`, default-deny network (`--network=none`), and a per-sandbox host Unix-socket gateway that is blocked by default and works with `--host-uds=open` plus an absolute root path.
- Kata Containers runs a microVM with read-only rootfs, writable ephemeral `/workspace`, memory/CPU limits, default-deny network, and a host-side `vsock` listener that checks `sockaddr_vm.svm_cid == guest_cid` on every `accept()`.
- Two parallel Kata microVMs cannot use each other's `vsock` listener: the listener rejects the neighbor's peer CID and the guest receives `REJECTED`.

Restrictions and remaining `[REQUIRES VERIFICATION]` items:

- Kata evidence requires a privileged host helper/runner with `/dev/kvm`, `/dev/vhost-vsock`, `/dev/fuse`, host `containerd`/`ctr` and `--shm-size=4g` because the current developer host user lacks `/dev/vhost-vsock` access. Standard GitHub-hosted Ubuntu runners do not officially support nested virtualization (experimental); `/dev/kvm` may be present experimentally, but those privileged devices, host `containerd`/`ctr`, shared memory and stable KVM are not guaranteed. No KVM-capable runner (dedicated or bare-metal) is registered, so this path remains `[REQUIRES VERIFICATION]`; `mise run ci:kvm-check` is a manual prerequisite check for a future KVM-capable runner (ADR-0021).
- Rootless gVisor host cgroup/device enforcement and CPU/PIDs quota enforcement, and Kata PIDs quota propagation, need a delegated-cgroup/root verification path in `XF-30`/`XF-51`.
- Production guest images, host-side proxy lifecycle, fencing/rotation and multi-run listener cleanup remain for `XF-6`, `XF-7`, `XF-30` and `XF-51`.

## Clearance records

No brand, domain, or package clearance is part of `XF-5`.
