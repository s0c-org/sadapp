# FreeBSD Host Agent package scaffold (experimental)

`scripts/freebsd/build_package.sh` stages a native or prebuilt binary with a
root-only environment-file wrapper and `rc.d` service. This is source/package
authoring scaffolding; it has not been built or accepted on FreeBSD in the
maintainer's Linux verification environment.

Create `/usr/local/etc/sadapp-host-agent/agent.env`, keep it owned by
`root:wheel` with mode `0600`, and enable the service with:

```sh
sysrc sadapp_host_agent_enable=YES
service sadapp_host_agent start
```

The service refuses symlinked or broadly readable configuration and does not
put enrollment secrets in command-line arguments. FreeBSD package installation,
upgrade, removal, native collectors, hardware access, queue replay, and service
behavior remain unverified. No OpenBSD or NetBSD package is implied. See
[the platform matrix](../../PLATFORM_COMPATIBILITY.md).
