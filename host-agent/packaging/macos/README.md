# macOS Host Agent package (experimental)

This directory is native build and packaging scaffolding, not release
acceptance. The resulting unsigned `.pkg` installs for Intel or Apple Silicon
using the architecture of the build host.

The package installs the binary under `/usr/local/bin`, a root-only environment
file under `/usr/local/etc/sadapp-host-agent`, and an unsigned system
LaunchDaemon. The daemon is not bootstrapped by the installer. Configure the
environment file with mode `0600`, then load it explicitly:

```sh
sudo launchctl bootstrap system /Library/LaunchDaemons/org.sadapp.host-agent.plist
```

Do not pass enrollment secrets as process arguments. The launch wrapper refuses
symlinked configuration and configuration not owned by `root:wheel` with mode
`0600`. The package postinstall preserves an existing configuration.

Run the native macOS workflow before treating a package as buildable. The
current package is unsigned and has not completed real-hardware lifecycle,
enrollment, queue-replay, launchd, update, or uninstall acceptance. See
[the platform matrix](../../PLATFORM_COMPATIBILITY.md).
