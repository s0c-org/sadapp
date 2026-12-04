# Host Agent platform compatibility

This matrix records only implemented evidence and explicitly separates source
scaffolding from accepted runtime/package behavior. “Available” means the
collector attempts to report real data; “unsupported” means the platform must
not infer a healthy zero.

| Platform | Build/package evidence | Service packaging/security | Core | Docker | Virtualization | Sensors | GPU | Acceptance status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Linux x86_64, arm64, armhf | Native/cross DEB and RPM build paths | Root systemd service with protected state | Yes | Local Unix socket, read-only HTTP | Proxmox VE QEMU/LXC | Linux hwmon; SMART optional | NVIDIA, AMD/Intel DRM/sysfs | Released Linux matrix is x86_64/arm64; ARMHF remains outside stable acceptance |
| Windows 10/11 and Server 2019+ x64 | Native MSVC build and lifecycle-tested self-signed MSI path | `LocalService` monitoring service, service SID/DPAPI ACLs, separate `LocalSystem` read-only inventory service | Yes | Unsupported | Unsupported | Cached Windows Update and optional SMART; no general thermal/fan collector | NVIDIA nvidia-smi; AMD ADL; Intel DXGI identity and dedicated VRAM inventory | Alpha/evaluation. Production signing and full client/server runtime matrix remain open |
| macOS, native runner architecture | `host-agent-portability.yml` runs native tests and creates an unsigned `.pkg` | Root LaunchDaemon with a root-owned `0600` env file; installer does not auto-load it | Intended; native CI scaffolding added | Unix socket adapter can be attempted when `DOCKER_HOST` points to a local Docker socket | Unsupported | Unsupported at this revision | No supported macOS collector at this revision | Not accepted here: package lifecycle, enrollment, queue replay, launchd and hardware collectors need native acceptance |
| FreeBSD x86_64/arm64 by native build | `scripts/freebsd/build_package.sh` and `pkg` scaffold only | `rc.d` service uses the same protected environment-file wrapper | Intended; not natively verified | Unix socket adapter may compile; not runtime verified | Unsupported | Unsupported at this revision | Unsupported at this revision | Scaffold only. Build, install, hardware, lifecycle and runtime are unverified |
| OpenBSD / NetBSD | No target package scaffold | None | No compatibility claim | No compatibility claim | Unsupported | Unsupported | Unsupported | Not supported by this slice |

## Explicit boundaries

- Linux package acceptance does not certify Apple or BSD behavior.
- macOS and FreeBSD scaffolding does not establish release or customer support.
- Windows Docker, Hyper-V guest inventory, and other virtualization backends are
  still unsupported. The existing Windows LocalService boundary is not relaxed
  to gain these features.
- Windows Intel GPU parity is intentionally limited to read-only DXGI adapter
  identity and dedicated VRAM capacity. Utilization, used memory, temperature,
  clocks, power and fan values remain absent unless a bounded vendor API is
  implemented and natively accepted.
- Sensors, package inventory, Docker and virtualization may report unavailable
  or unsupported; they must not be presented as collected zero values.
- The Windows MSI remains the authoritative Windows packaging and service
  lifecycle path. macOS and BSD files do not alter it.

See the macOS and FreeBSD packaging READMEs for operator steps and remaining
acceptance gates.
