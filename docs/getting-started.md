# Getting started

Sadapp separates managed devices from the services and checks that run against them. Begin at **Onboard Device** (`/onboarding`) when you want to add an Agent, SNMP device, ping target, or website. Use **Local Network Collectors** (`/settings/local-network-collectors`) when checks must originate inside a private network.

## Choose a collection path

- **Host Agent** runs on a Linux host and reports host metrics such as CPU, memory, disks, and interfaces.
- **SNMP** reads the metrics exposed by network devices and appliances. It does not install software on the target.
- **Monitoring workers** run scheduled reachability and service checks from registered locations.
- **Local Network Collector (LNC)** runs bounded discovery and approved checks inside an allowed private CIDR.

These sources are not interchangeable. A TCP service discovered on a LAN is not a managed host and will not have CPU or memory readings until a suitable Agent or SNMP source is configured.

## Add your first device

1. Open **Onboard Device**.
2. Choose Agent, SNMP, Ping, or Website.
3. Enter a display name and target. For worker checks, select an available worker location when required.
4. For SNMP, choose v1, v2c, or v3 and enter the matching credentials. Secrets are stored in the vault and are not shown again.
5. Save the device and follow the resulting settings or installation instructions.

For private addresses, make sure the selected worker can reach the target or use an enrolled LNC whose allowed CIDRs contain it.

## Find the result

- **Hardware** lists hosts, network devices, and appliances with host telemetry.
- **Software** lists websites, ports, and other service checks.
- Open a resource name for its details, current readings, and available actions.
- Open **Settings → Local Network Collectors** to check collector heartbeat, task state, and upload receipts.

## Navigation, appearance and mobile use

The customer workspace uses a persistent, collapsible sidebar on desktop and a navigation drawer on phones. The mobile bottom bar provides shortcuts to Overview, Hardware, Software and Discovery; open the navigation drawer for settings, support and the other workspace destinations. Search is available in page headers and with **Ctrl/Cmd + K**.

Fleet maps automatically refresh two minutes after each completed fetch while the tab is visible; returning to a hidden tab refreshes immediately. Manual refresh remains available. The map stays visible during updates with a compact gold loading mascot; a failed refresh retains the previous snapshot and shows an error. **Map options**, **Map key** and **Browse** open in-map panels, including in fullscreen. Key and Browse scroll within the map instead of extending below it.

Open **Settings → UI settings** to choose **Graphite night**, **Amber gold** or **Violet dusk**, standard or wide page width, LTR or RTL layout, and standard or larger text. Motion follows each device's accessibility setting unless you select **Reduce motion**, which also disables chart and notification-flow animations. Compact inventory rows and discovered-workload visibility share the account preferences used by Hardware and Software.

**Amber gold** is the default for new browsers and for **Reset to defaults**. Existing
saved color choices are preserved. The SadApp running-server identity is gold across
navigation, loading states, favicons and installed-app icons.

**Workspace background** is independent of the color theme: choose **Dark solid**
(default) for a uniform surface or **Brighter ambient** for theme-colored gradients
and a subtle grid. The choice applies consistently to workspace and settings pages,
including maintenance and alerting, and to public sign-in and recovery screens.
It previews, saves and syncs with your other appearance preferences. Published
status pages keep their publisher-selected presentation.

Initial page loads use the running server alongside a labeled loading state or
page-shaped skeleton. Background refreshes retain the last loaded content where
available and use a compact updating indicator; retained data can be outdated if
refresh fails. Buttons keep compact spinners. Reduced motion keeps the mascot static,
and loading states do not simulate progress or delay completed requests.
Route changes, access checks and the first data request reuse the destination's
loading surface. Missing pages and request failures show themed recovery guidance,
not an indefinite skeleton.

Appearance changes preview immediately. **Save preferences** stores all UI preferences on your account; other devices load them after signing in or returning to the app. A local cache prevents appearance flashing during loading and supports the installed PWA. Until your first account-wide save, existing browser appearance remains the starting point; old Forest selections become Amber. **Discard changes** or leaving the page restores the saved appearance. **Reset to defaults** changes only the draft until saved. Staff administration keeps its independent palette.

Use **Install as app** in the sidebar footer (also available in the phone's navigation drawer), or open **Settings → App & feedback**. When the browser offers installation, the button opens its native prompt only after you click. Otherwise, follow the Safari/iOS, Android or desktop browser instructions shown there. Installation requires browser support and HTTPS (or localhost); embedded browsers may need opening in a full browser. The install shortcut is hidden when running in a standalone app window. SadApp cannot reliably detect every existing installation when opened in a regular browser tab.

The sidebar's **Feedback** shortcut opens the existing bug-report form with the current page path, without query strings. The support center also accepts feature suggestions and private support tickets. Review optional diagnostics before sending; do not include credentials or secrets. Bug reports are private unless you enable community visibility; feature requests are visible to signed-in users.

The installed app opens the dashboard, supports portrait and landscape layouts, and reserves space for device safe areas. Its native launch splash uses the gold icon on charcoal where supported by the operating system. Full website and installed-app loads show a brief "Opening SadApp..." mascot until the app hydrates, then hand off to the page or its data-loading skeleton without an artificial delay. In-app navigation and resuming an already-open app do not replay this startup screen. If startup stalls, connection guidance and a reload link appear after 12 seconds. Offline navigation shows an explicit offline page rather than a cached account dashboard; monitoring data and authenticated API responses are not stored in the service-worker cache.

Installed-app icons use versioned PNG URLs so a branding update does not reuse an old
year-cached icon. After deploying an update, open SadApp online and fully close and
reopen the installed app. Native launcher icons and splash screens are managed by
the browser/operating system and can update later than the website. If they remain
old, remove the installed app and install it again from the updated site. On iOS,
remove the old Home Screen shortcut and add it again. Reinstalling can require
signing in again; it does not delete your server-side account or monitoring data.

Start with [Host Agent](devices/host-agent), [SNMP devices](devices/snmp), or [Local Network Collector](devices/local-network-collector) for setup details.