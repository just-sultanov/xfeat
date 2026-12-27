# CI runners

`.github/workflows/ci.yml` uses hosted `ubuntu-latest` runners for base checks and the dev-compose smoke test, plus three dedicated self-hosted runner pools:

| Labels (`runs-on`)                   | Required tooling                                                                        | Used by                                               |
| ------------------------------------ | --------------------------------------------------------------------------------------- | ----------------------------------------------------- |
| `self-hosted`, `linux`, `x64`, `kvm` | Docker Engine, `/dev/kvm` readable/writable by the runner user, `kata-runtime`, `runsc` | `XF-1` KVM prerequisite check, sandbox tests, `XF-30` |
| `self-hosted`, `macOS`, `arm64`      | Docker/Podman, Xcode command line tools, mise                                           | `XF-13`, `XF-51`, `XF-58`                             |
| `self-hosted`, `Windows`, `x64`      | Docker/WSL2/Hyper-V, Git Bash, mise                                                     | `XF-12`, `XF-51`, `XF-58`                             |

All build, test and verification commands go through `mise run ...`; workflows only check out the repository, install the pinned mise version (`2026.12.19`) and invoke tasks from `mise-tasks/`.

Until the self-hosted runners are registered, the `kvm-sandbox`, `macos-runner` and `windows-runner` jobs are skipped. After registering them, create the repository variable `XFEAT_SELF_HOSTED_RUNNERS=true` to enable those jobs.

## KVM runner prerequisites

```sh
# On the Linux runner host, as root:
ls -l /dev/kvm
usermod -aG kvm <runner-user>
# Install Kata Containers (kata-runtime) and gVisor (runsc) from their official packages.
kata-runtime --version
runsc --version
```

`mise run ci:kvm-check` fails unless `/dev/kvm` is a character device readable and writable by the runner user and both `kata-runtime` and `runsc` are on `PATH`.
