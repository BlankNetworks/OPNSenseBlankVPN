# Blank VPN & Proxy

Blank VPN & Proxy is an OPNsense plug-in that routes selected devices and services through WireGuard, OpenVPN gateways, Tor, or proxy servers. Choose an exit, assign it in Local Network or Tailscale Network, and use your existing OPNsense login to manage it. Multi-Path can send different destinations through different exits.

For a device that must never use direct ISP Bypass destinations, choose **All traffic** to one saved server or group, then check **Torrent Mode** in Local Network or Tailscale Network and press **Save**. Torrent Mode forces Kill Switch on. It ignores Bypass lists, including China Rules, for only that device; those lists and every other device's rules remain unchanged. Torrent Mode currently supports IPv4 torrent traffic only; public IPv6 is blocked, with IPv6 support planned for a future update. Public IPv4 and the device's router DNS use the selected tunnel. Local network access remains available. If the selected tunnel or all group members fail, internet traffic stops. Confirm your VPN provider permits BitTorrent, and verify each client with a harmless torrent IP test and an outage test before relying on the route.

Multi-Path keeps **China Rules**, **Youtube + (TV & Music)**, **Apple**, and **Google** at the top. All four have **Test**, **Edit**, **Update**, **Download**, and **Details**. China and YouTube use checksum verified repository snapshots; Apple and Google have bundled defaults and can pull checksum verified base lists from `data/apple-rules/` and `data/google-rules/` in this repository. YouTube includes its previous domains and 34,257 user supplied public IP ranges. Streaming addresses may be shared or stale, so verify a device's actual route.

The four built-in lists keep their base entries separate from user edits. **Edit** accepts additions and exact exclusions; these survive **Update**, reboot, and backup/restore. **Download** exports the effective list. To exclude an entry, copy its exact spelling from the download. Each fixed list accepts up to 1,000 additions and 1,000 exclusions, with 128 KiB per field. **Netflix is a normal custom list**: an upgrade converts an existing Netflix snapshot into editable entries while preserving its selected exit. Fresh installs do not create a Netflix list. Use **Edit** to add or remove entries, or **Remove** to delete the list; it is not updated automatically.

China Rules omits generic Apple domains, including `apple.com`, `aaplimg.com`, `apple-mapkit.com`, `cdn-apple.com`, and `mzstatic.com`. It keeps `apple.cn`, `apple.com.cn`, and `icloud.com.cn` for China-specific routing. The separate Apple default contains the generic Apple domains, the existing Apple destinations, and three Apple IPv6 ranges. The Google default preserves the existing Google Services list on upgrade. Both defaults start unassigned on a fresh installation; **Edit** can add or exclude entries. Refresh China Rules with **Update** to download the latest filtered snapshot.

[Downloadable custom lists](data/streaming-lists/README.md) provide British Streaming (BBC iPlayer, ITVX, Channel 4), Netflix, and USA Streaming (Hulu, Peacock, Paramount+, Max, Prime Video, and Disney account endpoints). Import a file as a custom Multi-Path list and choose its exit; these files are separate from the four defaults.

The custom list presets are **Hulu** and **WhatsApp**. WeChat is covered by China Rules and has no separate preset. The WhatsApp preset includes `whatsapp.com`, `whatsapp.net`, and `wa.me`; Blank VPN learns current resolved IP addresses for those domains. WhatsApp shares network space with other Meta services, so no broad static Meta IP range is bundled. Calls and clients using other hostnames or direct IPs may need additional rules; verify the actual route on a client.

For Full or Full + Multi-Path routes, common STUN/TURN ports follow the selected base tunnel even when a broad Google or other Bypass list matches the server. They block if the tunnel is unavailable. Browser WebRTC still needs a client test because it can reveal local candidates or use other ports. See [routing privacy and verification limits](docs/SECURITY_AND_PRIVACY.md).

If saving a Multi-Path destination reports an overlap, open **Details** in the error. It names the entry you tried to route, the other list, and its matching entry. Narrow a broad suffix such as `.uk` if it claims a site that belongs to another routed list; the rejected save leaves existing routes unchanged.

**Checking a service route:** A saved Multi-Path domain or IP is routed when its current destination address matches that service's learned or explicit address set. The client must use DNS visible to the router for domain learning; cached or encrypted DNS can leave an address unknown. Follow any CNAME chain to its final hostname and add that exact hostname if the resolved IP is missing from the service. Check the actual connection's selected route as well as the exit IP. Local and Tailscale assignments use the same saved service when it is scoped to both. The [British TV live test](VALIDATION.md#british-tv-multi-path-live-routing-2026-12-07) shows this check; it does not guarantee that every streaming provider accepts an exit.

[English](README.md) · [简体中文](README.zh-CN.md) · [Detailed setup](#install-or-upgrade) · [Screenshots](#screenshots) · [Routing privacy and verification limits](docs/SECURITY_AND_PRIVACY.md)

## Install by SSH

Save an OPNsense configuration backup, replace `root@ROUTER` with your router's SSH address, and run this command **on your computer**. The installer selects the matching OPNsense series and CPU architecture, verifies the signed FreeBSD package catalog and package digest against a pinned public key, checks required packages, and saves another protected configuration backup before installing.

```sh
ssh root@ROUTER 'sh -s' <<'ROUTER'
set -eu
stage=$(mktemp -d /tmp/blankvpn.XXXXXXXX)
trap 'rm -rf "$stage"' EXIT
base=https://blanknetworks.github.io/OPNSenseBlankVPN
fetch -q -o "$stage/repo.pub" "$base/pkg/repo.pub"
[ "$(sha256 -q "$stage/repo.pub")" = dad2499cd97e6c44f590daa89a62ef6a05527c328c6324d3908c3d6045dc1e88 ]
fetch -q -o "$stage/install-latest.sh" "$base/install-latest.sh"
fetch -q -o "$stage/install-latest.sh.sig" "$base/install-latest.sh.sig"
openssl dgst -sha256 -verify "$stage/repo.pub" -signature "$stage/install-latest.sh.sig" "$stage/install-latest.sh"
sh "$stage/install-latest.sh"
ROUTER
```

Open **VPN → Blank VPN & Proxy → Dashboard** in the OPNsense HTTPS WebGUI after installation. Existing settings stay in place during an upgrade. New installations start with routing and Tor disabled. [Manual installation and required setup](#install-or-upgrade)

On a fresh install, **LAN** is preselected, **Default Connection** is Local ISP, and Local routing, Tailscale routing, and Tor are off. VPN Login opens with **Mullvad** selected. Multi-Path shows China Rules, Youtube + (TV & Music), Apple, and Google; none has an exit until you assign one. Saved device rules and a saved Default Connection, including Multi-Path, remain in OPNsense configuration across package upgrades and restarts. New devices and devices saved only with a name inherit Default Connection; choosing a device route overrides it. Select **(Choose routing)** beside VPN Service or Proxies to open Local Network. In Local or Tailscale devices, select the underlined **Torrent Mode** or **Kill Switch** heading for its behavior and bypass rules.

### Download packages directly

The [0.8.194 release assets](https://github.com/BlankNetworks/OPNSenseBlankVPN/releases/tag/v0.8.194) are available for inspection. Use the signed repository installer above for installation or upgrade; a checksum beside a downloaded asset alone does not authenticate its publisher.

| OPNsense | x86-64 / amd64 | ARM64 / aarch64 |
| --- | --- | --- |
| 26.7 / FreeBSD 15 | [Package](https://github.com/BlankNetworks/OPNSenseBlankVPN/releases/download/v0.8.194/os-blank-vpn-0.8.194-amd64.pkg) · [SHA-256](https://github.com/BlankNetworks/OPNSenseBlankVPN/releases/download/v0.8.194/os-blank-vpn-0.8.194-amd64.pkg.sha256) | [Package](https://github.com/BlankNetworks/OPNSenseBlankVPN/releases/download/v0.8.194/os-blank-vpn-0.8.194-aarch64.pkg) · [SHA-256](https://github.com/BlankNetworks/OPNSenseBlankVPN/releases/download/v0.8.194/os-blank-vpn-0.8.194-aarch64.pkg.sha256) |
| 26.1 / FreeBSD 14 | [Package](https://github.com/BlankNetworks/OPNSenseBlankVPN/releases/download/v0.8.194/os-blank-vpn-0.8.194-26.1-amd64.pkg) · [SHA-256](https://github.com/BlankNetworks/OPNSenseBlankVPN/releases/download/v0.8.194/os-blank-vpn-0.8.194-26.1-amd64.pkg.sha256) | [Package](https://github.com/BlankNetworks/OPNSenseBlankVPN/releases/download/v0.8.194/os-blank-vpn-0.8.194-26.1-aarch64.pkg) · [SHA-256](https://github.com/BlankNetworks/OPNSenseBlankVPN/releases/download/v0.8.194/os-blank-vpn-0.8.194-26.1-aarch64.pkg.sha256) |
| 25.7 / FreeBSD 14 | [Package](https://github.com/BlankNetworks/OPNSenseBlankVPN/releases/download/v0.8.194/os-blank-vpn-0.8.194-25.7-amd64.pkg) · [SHA-256](https://github.com/BlankNetworks/OPNSenseBlankVPN/releases/download/v0.8.194/os-blank-vpn-0.8.194-25.7-amd64.pkg.sha256) | [Package](https://github.com/BlankNetworks/OPNSenseBlankVPN/releases/download/v0.8.194/os-blank-vpn-0.8.194-25.7-aarch64.pkg) · [SHA-256](https://github.com/BlankNetworks/OPNSenseBlankVPN/releases/download/v0.8.194/os-blank-vpn-0.8.194-25.7-aarch64.pkg.sha256) |

## Compatibility

Blank VPN & Proxy builds separate packages for OPNsense Community Edition 25.7.x, 26.1.x, and 26.7.x. The router must have a matching FreeBSD package ABI, standard WebGUI process mode, WireGuard, and Dnsmasq. Choose the package for the exact OPNsense series and architecture shown by `opnsense-version -a` and `pkg config ABI`.

| OPNsense series | FreeBSD ABI | Release package suffixes | Runtime dependencies |
| --- | --- | --- | --- |
| 25.7 | `FreeBSD:14` | `25.7-amd64`, `25.7-aarch64` | PHP 8.3 cURL, Python 3.11, Dnsmasq, os-tor |
| 26.1 | `FreeBSD:14` | `26.1-amd64`, `26.1-aarch64` | PHP 8.3 cURL, Python 3.13, Dnsmasq, os-tor |
| 26.7 | `FreeBSD:15` | `amd64`, `aarch64` | PHP 8.5 cURL, Python 3.13, Dnsmasq, os-tor |

OPNsense officially distributes x86-64 images. ARM64 requires a compatible community OPNsense image with the matching FreeBSD ABI and an OPNsense package source for its dependencies. Check the board's image notes before installing. OpenWrt, Linux firmware, and 32-bit ARM require a different package and runtime. The older-series packages are compatibility builds; live VPN, proxy, DNS, and Kill Switch routing on 25.7 and 26.1 still need router tests before they can be considered fully verified. [Official hardware support](https://docs.opnsense.org/manual/hardware.html) · [Community ARM64 images](https://github.com/maurice-w/opnsense-vm-images/releases) · [Validation](VALIDATION.md)

<a id="lab-installation"></a>

## Install or upgrade

Already installed? Open **VPN → Blank VPN & Proxy → Dashboard → System Settings → Package updates** and follow [Update from the WebGUI](#update-from-the-webgui). For a first install or an SSH upgrade, use the [SSH command at the top of this page](#install-by-ssh).

The [installer](scripts/install-latest.sh) selects the router's OPNsense series and architecture, verifies its package checksum, and saves a protected configuration backup. On a fresh router, it installs any missing Dnsmasq, PHP cURL, Python, or os-tor packages from the configured OPNsense repository. It checks the package plan first and stops if that plan would change an existing package. A supported series and ABI plus access to that repository are required. Keep console access available when testing routing. For manual installation from the local console, use **8) Shell** and check `opnsense-version -n`, `opnsense-version -a`, and `pkg config ABI` against [Compatibility](#compatibility). [OPNsense console and SSH](https://docs.opnsense.org/manual/install.html)

Tailscale SSH may periodically require a fresh approval if its rule uses **check** mode. A tailnet administrator can change that rule to **accept** if appropriate. [Tailscale SSH check mode](https://tailscale.com/docs/features/tailscale-ssh#check-mode)

### Required setup after installation

The package starts with routing disabled. Choose the path you use; Tailscale settings are needed only for Tailscale clients.

| Path | Changes to make |
| --- | --- |
| Local VPN or proxy | Add a server in **VPN Login** or **Proxy Login**. In **Local Network**, choose the LAN/VLAN interface and coverage, assign the server, then enable routing. See [Choose routing coverage](#choose-routing-coverage). |
| OpenVPN client | In **VPN Login → OpenVPN**, upload a provider `.ovpn` client profile, or open **Configure OpenVPN manually**. Save it, then choose the resulting VPN server in **Local Network**, **Tailscale Network**, **Group Lists**, or **Multi-Path Settings**. You can still attach a client and gateway already configured in OPNsense. |
| Tailscale exit-node client | Install and connect Tailscale separately. In OPNsense Tailscale settings, enable **Advertise Exit Node** and advanced **Disable SNAT**, and turn off **Accept DNS**. Approve the exit node in Tailscale admin and select it on the client. Add the router's Tailscale IP as a global nameserver with **Use with exit node** and **Override DNS servers** enabled. Then choose **Tailscale** coverage and assign a server in Blank VPN. See [Assign a Tailscale peer](#assign-a-tailscale-peer). |

For Tailscale, the DNS override changes DNS for every device in the tailnet, including devices without a Blank VPN routing rule. Those devices must be able to reach this router. Check the selected client's web IP and DNS resolver after setup. If the browser uses Secure DNS or another encrypted resolver, configure that separately; the router's port 53 redirect cannot select its provider.

### Package verification

The release downloads and `.sha256` files support inspection, but a checksum served beside a package does not authenticate its publisher. The signed repository installer is the supported installation path. It uses the public key pinned in the installer to verify the FreeBSD package catalog before fetching the package. If the dependency plan would upgrade an existing router package, update OPNsense Firmware first.

For an upgrade, follow either path over the existing installation. Verify with `pkg info os-blank-vpn` and open **VPN → Blank VPN & Proxy → Dashboard** in your existing HTTPS WebGUI. New installations start with routing disabled and do not need Tailscale. Tor client routing and exit hosting also start disabled. The package does not start a proxy tunnel or load its TUN driver until a selected routing policy needs one. Tailscale integration is available only when Tailscale is separately installed, configured as an exit node, and enabled in Blank VPN's Tailscale routing scope. This standalone release package includes the proxy runtimes and Clash YAML parser. It declares its OPNsense, Dnsmasq, PHP cURL, Python, and os-tor dependencies.

### Proxy cores in OPNsense plugin builds

The standalone release above downloads its pinned, verified core builds from
Blank Networks. A separately staged upstream OPNsense plugin build can instead
use optional core packages installed and updated through **System → Firmware →
Plugins**. In that mode, Blank VPN shows which core packages are installed and
which are present in the router's package catalog; it does not download core
binaries itself. Install only the packages required by the proxy protocols you
use. Availability depends on the OPNsense release and architecture. In the CE
26.7 amd64 catalog checked on 2026-11-22, Xray is published but Mihomo and
tun2socks are not, and those two are required for the proxy tunnel path. The CE
26.7 aarch64 catalog is not available. These catalog limitations must be
resolved before the upstream package-managed build can offer its full proxy
functionality on those targets.
The upstream plugin build is not yet available from Firmware; see the
[contribution readiness plan](docs/OPNSENSE_PLUGIN_PR_READINESS.md).

For delegated access, assign **VPN: Blank VPN & Proxy: View devices and connections** or **VPN: Blank VPN & Proxy: Manage tunnels and policy routing** in the OPNsense user manager.

### Update from the WebGUI

1. Sign in as a WebGUI administrator over HTTPS. Open **VPN → Blank VPN & Proxy → Dashboard → System Settings** and click **Check for update**. The first successful check sets up the signed package source automatically.
2. Click **Update** when a newer version is shown. The WebGUI and VPN connections may briefly reconnect. Reload the dashboard after the update finishes.

Once the first check succeeds, **System → Firmware → Updates** can also find Blank VPN & Proxy releases. Version 0.8.15 has a separate **Enable signed updates** button. Click it once if you start from that release's WebGUI.

The in-plugin update installs the signed Blank VPN & Proxy package for the router's current OPNsense 25.7.x, 26.1.x, or 26.7.x series. It does not upgrade OPNsense itself. The OPNsense Firmware page manages system updates. [OPNsense firmware management](https://docs.opnsense.org/manual/firmware.html)

## Screenshots

Preview the dashboard before installing. These images illustrate an earlier dashboard build; controls may differ in the current release. Click an image to view it full size.

<table>
  <tr>
    <td width="50%" valign="top">
      <h3>VPN Login</h3>
      <p>Choose a Mullvad location, name the tunnel, and select its WireGuard port.</p>
      <a href="docs/screenshots/vpn-login.png"><img src="docs/screenshots/vpn-login.png" alt="VPN Login with Mullvad account status, server selection, tunnel name and WireGuard port" width="640"></a>
    </td>
    <td width="50%" valign="top">
      <h3>Saved VPN servers</h3>
      <p>Review status, ports and test results; manage individual or selected servers.</p>
      <a href="docs/screenshots/saved-vpn-servers.png"><img src="docs/screenshots/saved-vpn-servers.png" alt="Saved VPN servers with selection checkboxes, status, port, test results and actions" width="640"></a>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>Proxy Login</h3>
      <p>Import proxy configurations and manage subscriptions.</p>
      <a href="docs/screenshots/proxy-login.png"><img src="docs/screenshots/proxy-login.png" alt="Proxy Login with configuration import, subscription settings and core management" width="640"></a>
    </td>
    <td width="50%" valign="top">
      <h3>Saved proxy servers</h3>
      <p>View names, server details, protocols, cores and test results.</p>
      <a href="docs/screenshots/saved-proxy-servers.png"><img src="docs/screenshots/saved-proxy-servers.png" alt="Saved proxy servers showing names and groups, server endpoints, protocols, cores and test results" width="640"></a>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>Local Network</h3>
      <p>Choose routing coverage, interfaces and device rules.</p>
      <a href="docs/screenshots/network-settings.png"><img src="docs/screenshots/network-settings.png" alt="Local Network with routing coverage, interface selection and device rules" width="640"></a>
    </td>
    <td width="50%" valign="top">
      <h3>Multi-Path Settings</h3>
      <p>Assign domain and IP lists to different exits.</p>
      <a href="docs/screenshots/multi-path-settings.png"><img src="docs/screenshots/multi-path-settings.png" alt="Multi-Path Settings with domain and IP lists and a destination server" width="640"></a>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>Tailscale Network</h3>
      <p>Review exit-node readiness and dashboard access.</p>
      <a href="docs/screenshots/tailscale-settings.png"><img src="docs/screenshots/tailscale-settings.png" alt="Earlier Tailscale page with connection status and dashboard addresses" width="640"></a>
    </td>
    <td width="50%" valign="top">
      <h3>System Settings</h3>
      <p>Change appearance, check updates, and back up or restore settings.</p>
      <a href="docs/screenshots/system-settings.png"><img src="docs/screenshots/system-settings.png" alt="System Settings with appearance, package updates, backup and restore" width="640"></a>
    </td>
  </tr>
</table>

## Build

Run the following from the source directory on a matching OPNsense lab host to build with FreeBSD `pkg create` and verify with `pkg info -F`.

```sh
python3 build/package.py
```

On another development host, build the same package format with the cross-build path. This also checks the manifest, scripts, payload hashes, ownership and permissions.

```sh
python3 build/package.py --cross --arch amd64
python3 build/package.py --cross --arch aarch64
```

The package and SHA-256 file are written to `dist/`. To reproduce the bundled release on a Linux development host with Go, run `sh build/prepare-release.sh /tmp/blankvpn-runtime amd64`, followed by `python3 build/package.py --cross --arch amd64 --runtime-dir /tmp/blankvpn-runtime`. For ARM64, use `aarch64` for both commands.

To publish a new version, update `VERSION` in [build/package.py](build/package.py) and record the changes in [RELEASE_NOTES.md](RELEASE_NOTES.md). A push to `main` with `[publish release]` in the head commit message builds and verifies both packages. The workflow uses that version and the verified asset checksums to generate the install commands on the release page. After publication it verifies and deploys the signed firmware repository for both architectures.

## Open the dashboard

From a client on your LAN, open your existing OPNsense HTTPS address and select **VPN → Blank VPN & Proxy → Dashboard**. The direct path is `https://<router-ip>/ui/blankvpn/index`. Include your WebGUI port if it differs from 443. Blank VPN has a dedicated page in the OPNsense WebGUI, using the same OPNsense login. **Tailscale Network** shows Tailscale addresses when available.

The pages appear in this order: **VPN Login**, **Proxy Login**, **TOR Login**, **Group Lists**, **Multi-Path Settings**, **Local Network**, **Tailscale Network**, **System Settings**. Local Network starts with local routing and contains LAN/VLAN settings and local device IPs. Tailscale Network puts connection status, dashboard addresses, and the collapsed setup guide in one panel, followed by routing, peer IPs, and device rules. There is no network-scope dropdown to switch between them.

**Group Lists** shows saved servers from **VPN Login** in **VPN Servers** and servers from **Proxy Login** in **Proxy Servers**. VPN choices include the provider in parentheses, such as **Chicago (Mullvad)**. Mysterium and Nord locations stay under VPN Servers even when their extra tunnels use a proxy core internally. A server already assigned to a device or Multi-Path list can also join a group. An assigned group keeps its working member, tries the next saved member when that member fails, and blocks protected traffic while no member works. A temporarily offline provider does not prevent saving a group destination. Tor is a separate route and cannot be added to a group.

Groups hold the current working server until it fails, then advance through the saved order and wrap to the first server. A group can contain up to 128 saved VPN or proxy servers; a provider may allow fewer simultaneous sessions. If every member fails, health checks retry the failed servers in order. With Kill Switch enabled, public traffic is blocked during a failed path and any switch, and remains blocked until a group member works. The router never substitutes ISP traffic for a protected group. A Multi-Path destination also has its own block guard, including when the device has no base VPN. Proxy recovery can take more than one maintenance cycle while the next member starts or retries.

### TOR Login

The package includes OPNsense's `os-tor` dependency. **Tor updates** on TOR Login checks installed and available `os-tor` and `tor` versions in the configured OPNsense repository. It can install an update only when the package plan changes those two components alone; otherwise use native OPNsense Firmware to update required dependencies first. Updating Tor briefly interrupts its routes and SOCKS access.

Open **TOR Login**, check **Enable TOR**, and select **Save**. **Exit country preference** defaults to **Automatic (recommended)**, which lets Tor choose its exits. You can select a country for new Tor circuits; this global preference applies to every Blank VPN Tor route, not just one device. It narrows the relay pool, can reduce anonymity and reliability, and may fail when no suitable relay is available. Tor country selection is not a guaranteed physical location, so check the observed exit IP on the client. Blank VPN saves the preference and reapplies it after Tor restarts through its maintenance task. The page shows Tor's bootstrap progress from its control port; **Refresh status** reads it again. **Check Connection** sends an HTTPS request through the local Tor SOCKS listener to the Tor Project check endpoint and shows the exit IP when Tor confirms it. The check verifies the router; after assigning Tor to a device, verify that device's own public exit IP. Tor is available as an independent route for **Local Network**, **Tailscale Network**, and **Multi-Path Settings**. A routed Tor exit uses the bundled Mihomo and tun2socks cores in its own slot, leaving the 16 saved proxy route slots available. Tor accepts TCP streams; UDP applications, including many games, voice calls, and QUIC, cannot use it. Blank VPN requires a Kill Switch for a Tor base or device rule, and Multi-Path destinations assigned to Tor block when that exit is unavailable. Browser WebRTC still requires a client-side test. [OPNsense Tor setup](https://docs.opnsense.org/manual/how-tos/tor.html) · [Tor check](https://check.torproject.org/)

Open **TOR Login → Tor SOCKS5 access** to see separate **Local Wi-Fi** and **Tailscale** host, port, and status values. **Enable TOR** turns on both paths; turning it off closes both. Use the values shown for the network your device is using in any SOCKS5-capable app, and send hostname lookups through the proxy for onion sites. Neither route requires a username or password. In Blank Browser, select that SOCKS5 profile and leave **Allow direct fallback if proxy fails** off. The loopback address shown as **Router internal only** belongs on the router, not another device. Blank VPN binds Tor only to OPNsense's LAN address and adds only the configured LAN IPv4 subnet to Tor's SOCKS access policy. A static LAN IPv4 address and subnet are required before enabling Tor. Connect the LAN port and Wi-Fi access point before testing from a client. If custom LAN firewall rules block traffic to the router, allow TCP from the intended LAN subnet to the displayed SOCKS host and port; do not open it on WAN. The LAN port is Tor's displayed SOCKS port; it can differ from the Tailscale Serve port.

The built-in **Tor network** route already handles assigned devices and Tor's `.onion` DNS mapping. A second saved proxy pointing at the router's LAN SOCKS address would duplicate that route and would not inherit its onion DNS mapping. For a SOCKS-capable browser, use the displayed LAN or Tailscale SOCKS profile and have the browser send onion hostnames through the proxy.

On iPhone, **Settings → Wi-Fi → Configure Proxy** accepts an HTTP proxy, not this SOCKS5 endpoint. A SOCKS5 profile covers only apps that use it. For device-wide TCP routing on the router's Wi-Fi, assign the iPhone to Tor in **Local Network** and enable its Kill Switch; UDP traffic cannot use Tor and is blocked. A browser still needs to send onion hostnames through Tor to open `.onion` sites.

For Tailscale, connect the device to the tailnet and use the **Tailscale** card's host and port. If Tailscale is installed and connected, enabling Tor configures a tailnet-only TCP forward to Tor's loopback listener automatically. The maintenance task restores that forward after a Tailscale reconnect or router restart and removes it when Tor is disabled. Port 19050 must be free; Blank VPN does not replace another Tailscale service on that port. [Tailscale Serve](https://tailscale.com/docs/reference/tailscale-cli/serve) is private to the tailnet, unlike Funnel. Test a real onion page such as [DuckDuckGo's HTTPS onion](https://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/) with the profile selected. A 16-character v2 onion address [no longer works](https://support.torproject.org/tor-browser/encountering-issues/troubleshooting-onion-services/). An exit-IP check on an ordinary website verifies only Tor egress, not onion access. If a SOCKS endpoint is unavailable, a profile with direct fallback disabled must fail rather than switch to the ISP route.

Open **TOR Login → Host Exit Node** to host a public Tor exit. **Host Exit Node** is separate from **Enable TOR**; either or both may be on. Hosting is off by default. The Tor Project [advises against hosting an exit relay at home](https://community.torproject.org/relay/relays-requirements/) because traffic and abuse complaints are associated with the public IP. Use a network and provider that permit it. Enter a relay nickname, contact email, public IPv4 address, incoming TCP relay port, and bandwidth limit; acknowledge the risk and save. Blank VPN configures the native OPNsense Tor relay and limits exit policy to IPv4 TCP ports 80 and 443. It opens the selected inbound TCP relay port on OPNsense's WAN. If a modem or upstream firewall sits in front of OPNsense, forward that same port to the router. When hosting is enabled, TOR Login shows whether Tor itself has confirmed relay-port reachability; this can take time and does not establish that anyone is using the relay. Tor does not expose a reliable live count of people using an exit relay: one person may open many streams, and an exit cannot identify a unique user. Provide the local DNS resolver and exit notice/contact process recommended in the [Tor exit guide](https://community.torproject.org/relay/setup/exit/) before operating a public exit.

**Snowflake hosting:** A Snowflake proxy helps censored users reach Tor; it is not a Tor exit relay and does not carry their final website traffic from this router. Tor Project provides a [standalone FreeBSD setup](https://community.torproject.org/relay/setup/snowflake/standalone/freebsd/). Blank VPN does not currently install or manage a Snowflake daemon on OPNsense; package availability across supported firmware and live WebRTC/NAT connectivity still need verification before an enable switch can work reliably.

Use the displayed home IP on your LAN and the Tailscale IP or MagicDNS link when away. Each opens the Blank VPN page inside the OPNsense WebGUI. Use an HTTPS certificate trusted for the address or name you open. To open Blank VPN & Proxy immediately after login, set the OPNsense user’s preferred landing page to `ui/blankvpn/index`.

### Open from Tailscale

Open **Tailscale Network** to see its routing settings, peer IPs, connection status, and dashboard URLs. Select the underlined **Tailscale setup guide — click to view** to expand its steps. Use **Open OPNsense Tailscale settings** to manage the router's Tailscale connection and exit-node advertisement. Permit HTTPS only from peers that should manage OPNsense. [Tailscale setup for OPNsense](https://tailscale.com/docs/install/opnsense) · [Exit-node setup](https://tailscale.com/docs/features/exit-nodes)

The dashboard shows the direct Tailscale IP and its MagicDNS hostname when available. To open the WebGUI by MagicDNS name, an administrator must select **Allow MagicDNS name in WebGUI** on Tailscale Network. Blank VPN does not add the name during installation. Use the WebGUI’s existing HTTPS certificate settings. [MagicDNS](https://tailscale.com/docs/features/magicdns)

## VPN Login

Choose a service in **VPN Service** and select **Apply**. Sign in or add a compatible configuration, select a server and choose **Add server**. The server appears in **Saved VPN servers**. Select **Test** to check it or **Remove** to delete it once it is clear of routing rules. Open **Local Network** to assign it to LAN devices, or **Tailscale Network** to assign it to Tailscale peers. Each page has its own Whole-Network coverage controls.

Account-based setup requires the HTTPS WebGUI. Saved logins belong to your WebGUI user and persist across provider changes and plug-in upgrades. Blank VPN & Proxy keeps login credentials in private router files outside the OPNsense configuration export. Provider credentials and sessions can expire or be revoked. Mullvad's **Save login on this router** checkbox is selected by default; once saved, the login remains available for automatic reconnection until you choose **Sign out and forget login**. Signing in with the box cleared does not erase an earlier saved login.

The dashboard reads the router's selected language and supports all 20 OPNsense 26.7 WebGUI locales. Sign-in controls, dates, and server sorting follow that locale; the backend passes available OPNsense gettext translations to the browser. Plugin-specific text without a catalog translation remains in English. Change the WebGUI language in OPNsense settings, then reload the dashboard.

| Service | Setup in Blank VPN & Proxy |
| --- | --- |
| AzireVPN | Sign in with an [AzireVPN API token](https://www.azirevpn.com/docs/api/tokens) that can access your account and IP allocations. |
| IVPN | Sign in with your account ID and enter your authenticator code when prompted. If IVPN requires CAPTCHA, export a WireGuard profile from its Account Area. Account sign-in adds one WireGuard tunnel at a time; remove it before changing locations or signing out. IVPN's apps rotate WireGuard keys, but this account tunnel does not yet renew its key automatically. For long-running router service, download a current `.ovpn` file from [IVPN's OpenVPN generator](https://www.ivpn.net/en/openvpn-config/), select IVPN under **OpenVPN client**, and upload it. Enter the case-sensitive IVPN Account ID as VPN username and any nonempty password. Blank VPN uses IVPN's regular OpenVPN DNS, `10.0.254.1`, when neither the file nor the form specifies DNS. IVPN's manual WireGuard generator is also available in the Account Area. |
| Mullvad | Sign in with your account number. Saved servers have separate tunnels and share one registered device key on this router. |
| Mysterium VPN | Sign in to the Mysterium website, then approve this router as a separate step. Follow the [Mysterium sign-in walkthrough](#mysterium-sign-in-walkthrough). Add separate locations as separate tunnels, subject to your account's simultaneous connection limit. |
| NordVPN | Sign in with a [NordVPN router login token](https://support.nordvpn.com/hc/en-us/articles/45535038276753-How-to-generate-a-NordVPN-login-token-to-connect-to-a-VPN-server-on-a-router). The first NordLynx server uses native WireGuard. Additional NordLynx servers use isolated WireGuard sessions in Mihomo, with TCP/UDP forwarding and the same eight active slots shared with proxies. |
| Private Internet Access | Sign in with your PIA username and password. Choose a region to register a local WireGuard key. PIA can expire a registration after inactivity or server restart. Re-add the tunnel if needed. [PIA manual connections](https://github.com/pia-foss/manual-connections) |
| Proton VPN | Upload a Proton-issued WireGuard router config for each server. For OpenVPN, choose **OpenVPN** in VPN Login, select **Proton VPN** as the service, and upload Proton's `.ovpn` profile or enter its settings manually. Replace a WireGuard tunnel’s config to change locations. [Change Proton VPN servers](#change-proton-vpn-servers) |
| URnetwork | In **VPN Login → URnetwork**, save an API key, search for a city or use Best Available, and name a new hosted connection. Choose an existing connection when available. **Add to Proxies** saves an HTTPS proxy on Free; hosted WireGuard VPN and SOCKS5 require UR Pro. The Free account permits one active hosted connection, even when it is not used by Blank VPN. Remove that connection at UR.io to free the slot. The free native app VPN is a separate protocol. You can also import a downloaded WireGuard `.conf`. Hosted connections do not include native app post-quantum encryption. **Blank VPN & Proxy is independent and is not made or supported by URnetwork.** [URnetwork hosted proxies](https://ur.io/docs/hosted-proxies) |
| AirVPN, hide.me, OVPN, Windscribe | Generate a compatible WireGuard profile in the provider portal, then use **Import WireGuard**. You can also attach an existing OPNsense VPN gateway. |
| ExpressVPN, VyprVPN, Other VPN | Use **VPN Login → OpenVPN** for a supported `.ovpn` client profile or complete manual client setup. You can also attach a compatible OpenVPN or WireGuard tunnel already configured in OPNsense with an IPv4 gateway. |

URnetwork's HTTPS proxy uses Mihomo's HTTP proxy type with TLS enabled; Proxy Login labels that combination **HTTPS**. All server selectors group URnetwork exits under **URnetwork** and label hosted proxies with **(Proxy)** after the connection name. The dashboard hides the hosted proxy's token-bearing endpoint hostname. A passing unassigned proxy test checks client DNS and two HTTPS requests, but does not prove every site is reachable from the chosen country or that a device's TUN route works. Assign it to a device and test the sites you intend to use. Automatic client DNS uses a provider or subscription resolver when supplied, otherwise Quad9 and Google through the selected proxy. A supplied plain IPv4 DNS address is queried over TCP through the proxy so TCP-only exits can use it. Alibaba remains a manual choice unless the chosen proxy or subscription itself supplies it.

### OpenVPN client setup

1. Get a router or OpenVPN client profile from your VPN service. In **VPN Login → OpenVPN**, select its service, give the tunnel a name, and upload the `.ovpn` file. Enter the service's OpenVPN username and password when its profile uses `auth-user-pass`; these may differ from its website login. Enter a provider IPv4 DNS address if the profile omits one. You can override the profile's server port.
2. If no complete `.ovpn` profile is available, open **Configure OpenVPN manually**. Enter the server hostname, TCP or UDP port, provider IPv4 DNS, VPN credentials or a client certificate and key, CA certificate, and any TLS auth/crypt key, server certificate name, cipher, digest, MTU, and renegotiation settings supplied by the service. A client certificate and private key must be a matching pair.
3. Save the tunnel and use **Test** in Saved VPN servers. Then assign it in Local Network or Tailscale Network, or add it to a VPN Group List or Multi-Path rule. Confirm the assigned client's public IP and DNS before relying on the route. Keep Kill Switch enabled for clients that must stop when the tunnel is down.

The importer accepts an inline CA, optional inline client certificate/key, optional inline TLS key, up to eight same-transport fallback remotes, and IPv4 TUN clients. Keepalive defaults to 10 seconds with a 60-second restart timeout; the manual form lets you change both. OpenVPN retries failed hostname resolution indefinitely by default. The importer rejects unsupported directives rather than silently treating an incomplete profile as connected. Blank VPN keeps OpenVPN from changing the router's default route or registering its DNS globally; its saved DNS is used for protected routing. Server certificate verification is required. Saved credentials and private keys are stored in OPNsense's protected configuration; include the OPNsense configuration in an encrypted backup. If the VPN service needs other OpenVPN features, configure its client and gateway in OPNsense and use **Attach existing OPNsense VPN gateway**.

VPN and proxy servers appear in both **Local Network** and **Tailscale Network**, grouped alphabetically by service or proxy core. LAN and Tailscale devices can use different servers at the same time, subject to provider limits.

**Connection tests:** **Test** and **Test All** send HTTPS requests through the selected route. Up to six native VPN tunnels can be tested at once, including in a mixed VPN list; managed VPN proxies use a separate two-test lane. Proxy Login tests up to two servers at once using isolated temporary slots for unused servers. An active proxy uses its existing listener. An unused server uses a short-lived local listener, which may need a cold-start retry. Proxy tests require an answer from client DNS and two completed HTTPS checks. If only one HTTPS check passes, the result says **Unstable** instead of reporting a healthy server. **Fail** means a DNS or HTTPS probe failed; it does not by itself prove an assigned device lost its route. **Error** means the router could not complete the test request, so the result is unverified. Open the result for details and check the assigned device when troubleshooting a live route.

### Mysterium sign-in walkthrough

When you add a US state, Blank VPN sends the state from Mysterium's catalog and keeps that selection if the provider replies with a city. A conflicting country, IP type or explicit state still fails validation. When Mysterium supplies only a city, the state label describes the request. It is not an independent check of IP geolocation.

With Mihomo and tun2socks installed, **Add server** tests a temporary tunnel before saving. It then starts the saved tunnel separately and shows both timings. The first native WireGuard profile can still be added without those optional cores. In that case the router reports that only the saved tunnel was tested. A failed or unstable test cancels the trial. Multi-Path checks an active Mysterium destination again after a routing change.

**Ping** measures the time to receive a verified HTTPS response through the tunnel. Isolated tests also require working client DNS and a second successful HTTPS response. **Unstable** means the second request failed. A result marked **(retry)** means the first DNS and HTTPS checks failed and the same session subsequently passed. A pass describes connectivity at test time. Residential exits can change availability later.

1. In a browser that displays [Mysterium's account website](https://app.mysteriumvpn.com/login), such as Chrome, sign in to your Mysterium account. If you use email, request one magic link and open the **newest** email link in that same browser on the same device. Confirm the Mysterium account page opens. Opening the email link in a different browser may leave the original browser signed out. [Mysterium login help](https://help.mysteriumvpn.com/en/articles/12647414-how-to-log-in-to-mysteriumvpn)
2. Open **VPN → Blank VPN & Proxy → VPN Login** in the OPNsense HTTPS WebGUI. Choose **Mysterium VPN**, select **Apply**, then select **Start router approval**. The router approval request lasts five minutes. Complete the website login first so the request does not expire while you wait for email.
3. Open **Approve router access** in the browser where your Mysterium account is signed in. If the OPNsense page is in a different browser, right-click the approval link, copy its address, and paste it into the signed-in browser. Use the current link from Blank VPN; an older request cannot approve a newer one.
4. Mysterium labels the approval **Mysterium VPN Linux CLI** because Blank VPN uses its CLI-compatible authorization flow. On Mysterium's **Allow access?** page, select **Allow**. Website login alone does not approve the router.
5. Return to Blank VPN. It checks approval automatically; **Check approval** can also refresh it. Confirm **Login saved on this router**. In **Server type**, choose **Hosting servers** or **Residential IP servers**; each selection loads its own catalog. Choose a location and select **Add server**. The router retains this login until you select **Sign out**. If the five-minute request expired, select **Start router approval** again after finishing website sign-in.

Mysterium account login works without an active plan, but creating or using a tunnel may require a subscription. If browser authorization is unavailable, import a WireGuard configuration from the Mysterium account portal instead. [Router configuration guide](https://help.mysteriumvpn.com/en/articles/16010679-how-to-generate-wireguard-configuration-file)

The first Mysterium location uses OPNsense WireGuard. Additional locations use isolated WireGuard sessions in Mihomo because Mysterium can assign the same tunnel address to different locations. Install the Mihomo and tun2socks cores before adding a second location. These sessions share the eight active proxy slots. Each added location starts a provider session and counts against Mysterium's simultaneous connection limit. A transient limit response is retried once with that new location's key; a persistent limit means you need to disconnect an unused provider session or wait for one to expire before adding more. Removing a saved node locally may not free its provider session immediately. [Mysterium plan limits](https://help.mysteriumvpn.com/en/articles/7959648-frequently-asked-questions-faqs)

### Decentralized networks

**URnetwork:** Get an API key from your account. In **VPN Login → URnetwork**, save it and search for a country or city; the matching location is selected. Enter **New connection name** or select **Use connection** when an existing hosted connection is available. On Free, select **Add to Proxies → HTTPS → Save proxy**. Client DNS defaults to Automatic; a hosted proxy without a supplied resolver uses Quad9 and Google through that proxy. Choose Quad9, Google, Alibaba, or Custom when a connection needs another resolver. In **Proxy Login**, the **Client DNS** column shows the active choice; select it to change any saved proxy. Custom accepts a DNS-over-HTTPS URL or an IPv4 address whose server supports DNS-over-HTTPS. This setting applies to proxies, not hosted WireGuard VPN servers. Hosted WireGuard via **Add to VPN Servers** and SOCKS5 need UR Pro. The Free plan allows one active hosted connection, including one created outside Blank VPN; saving multiple real hosted endpoints requires plan capacity. Delete an unused connection in UR.io to free the slot. Issuing a new WireGuard config for an existing connection can retire its previous config after 30 days. Removing the Blank VPN API key leaves saved routes in place. Hosted connections do not include the native app’s end-to-end Post Quantum Encryption. Account-backed VPN traffic checks remain open. Blank VPN & Proxy is independent and is not made or supported by URnetwork. [URnetwork hosted proxies](https://ur.io/docs/hosted-proxies).

Proxy Login keeps each saved proxy's **Test**, **Edit**, and **Remove** actions on one compact line, including on narrow screens.

**URnetwork hosting:** Official provider binaries target Linux x86-64 and ARM64. The ARM64 binary was executed on an iStoreOS test router. OPNsense uses FreeBSD and has no verified provider binary, so this package does not offer URnetwork hosting. The URnetwork connection API key cannot authorize a host. [Provider releases](https://github.com/urnetwork/build/releases).

**NymVPN:** NymVPN does not provide standalone WireGuard or OpenVPN router profiles. Its rotating zk-nym credentials require the full client. A community OpenWRT package demonstrates a router implementation, but it is not an OPNsense/FreeBSD package. Blank VPN cannot sign into NymVPN or establish a Nym tunnel until the client and its credential rotation are ported and integrated. [NymVPN router support](https://support.nym.com/hc/en-us/articles/22692547666193-What-devices-and-operating-systems-does-NymVPN-support) · [NymVPN configuration support](https://support.nym.com/hc/bn/articles/32489677253137-Where-can-I-find-the-NymVPN-WireGuard-configuration-files)

**Orchid:** Orchid's [client source](https://github.com/OrchidTechnologies/orchid) is open, but an Orchid account connects through Orchid's own protocol, provider directory, and nanopayment system. The WireGuard and OpenVPN options in the Orchid app import **other VPN services into Orchid**; they are not Orchid server profiles that Blank VPN can import. Native Orchid support would require a FreeBSD client port and integration of its account, directory, payment, and tunnel lifecycle. Blank VPN does not offer Orchid sign-in or Orchid-network routing today. [Orchid client guide](https://docs.orchid.com/en/latest/using-orchid/)

Under **Devices and Routing Rules**, choose a saved server, **No VPN or Proxy**, or **Block internet** in a Local or Tailscale device's **Server** dropdown, then press **Save**. The adjacent **Kill Switch** checkbox shows the current setting and can be changed and saved separately for Full and Base VPN + Multi-Path rules. With it off, ordinary traffic may use the ISP if the base server fails; a failed Multi-Path server still blocks its matching destinations. No base server, No VPN, and Block have no adjustable Kill Switch. **Cancel** discards an unsaved choice; **Edit** opens routing mode, DHCP reservation, and other controls. A new device gets a Full rule when its inline server is saved; a DHCP lease may require the displayed reservation confirmation. For **Multi-Path**, choosing a server adds or changes its base VPN while keeping destination rules; choosing **No base server** keeps Multi-Path with the normal ISP route. **Test** reports the router's route latency or Fail beside the row actions without waiting for client traffic diagnostics; it does not prove the device's public exit IP. Select the underlined Device or Address heading to sort; the Address heading sorts IPs numerically. Pin/Unpin keeps a device above other online devices. Pins are saved on the router and survive package updates; an older browser-only pin is moved to the router when changed. Offline devices stay at the bottom. Both Local and Tailscale lists show Online or Offline when the router can verify availability.

For a NAS with two LAN ports sharing one IPv4 address, open **Edit** on its row and enter the second port's MAC in **MAC address 2**. Confirm both MACs belong to your NAS. Saving reserves the port with the active DHCP lease and creates one device rule. At least one port needs a DHCP reservation for the shared address. If there is no current lease to reserve, create the reservation in OPNsense, then refresh and save. Both ports must be on the same LAN interface; if both have reservations, they must point to the same IPv4 address. Blank VPN includes the pair in routing backups and quarantines the rule if an unknown MAC claims the address. Changing a device rule resets that device's existing connections so they reopen on the selected route. The firewall routes by IP, so a MAC-bound rule depends on accurate DHCP reservations and current address observations.

### Change Proton VPN servers

1. Open **VPN Login** in the HTTPS WebGUI. Choose **Proton VPN**, then **Apply**. Blank VPN remembers the last VPN service you selected in this browser. In **Router Config key**, follow **Sign in to Proton VPN** to Proton’s account website. Open **Downloads → WireGuard configuration**, create a router configuration for the server you want, and download its `.conf` file. The file contains a private key; keep it private. [Proton WireGuard configuration guide](https://protonvpn.com/support/wireguard-configurations)
2. Open **Upload router config**, name the tunnel, select the file, and choose **Upload router config**. To change locations or renew a revoked config, generate a new configuration for the desired server, select the saved tunnel, open **Upload replacement router config**, and upload the new file. The tunnel keeps its name and routing assignments. Use **Remove selected tunnel** to delete one manually; assigned tunnels may require removing their routing rules first. [Proton’s router guide](https://protonvpn.com/support/installing-protonvpn-on-a-router)
3. Free accounts should use one active Proton connection and replace its router config when needed. Paid accounts can keep valid tunnels and upload a separate config for each simultaneous connection. Use **Test** under **Saved VPN servers** to check a connection. **Restore imported gateway** appears only for a tunnel switched by an older Blank VPN version; it returns to that tunnel’s last uploaded config.

Proton sometimes downloads an IPv4-only file with both `0.0.0.0/0` and `::/0` in `AllowedIPs`. Blank VPN accepts it and configures only IPv4, because the file has no IPv6 tunnel address. Enable the Kill Switch on assigned routes to block IPv6 fallback. Saved VPN and proxy rows offer **Test**, **Edit**, and **Remove**; the test result is a latency in milliseconds or **Fail**. Saved Group Lists and Multi-Path group tests try servers in their saved order and stop at the first reply.

If a Proton import reports a malformed PrivateKey or PublicKey, choose the original downloaded `.conf` file instead of retyping or copying its lines. The error names the invalid field without displaying the key. Generate a fresh router configuration in Proton if the file has been edited, truncated, or shared. Do not send private keys in support messages.

The Proton website login is separate from the router's WireGuard tunnel. Blank VPN keeps the imported tunnel credential until you remove or replace that tunnel, even if the website session expires or a server is offline. WireGuard refreshes its traffic session keys automatically; there is no Proton website session to keep alive on the router. If Proton revokes the imported configuration, generate a new one on Proton's website and replace that tunnel's credentials. [Proton WireGuard key rotation](https://protonvpn.com/support/wireguard-key-rotation)

**Use OpenVPN instead.** Configure the provider's OpenVPN client and IPv4 gateway in OPNsense, then open **Upload router config → Add existing OPNsense VPN gateway** in Blank VPN & Proxy. The saved gateway can be assigned to devices and services. Change the OpenVPN server in OPNsense using the provider's configuration.

**Use two locations at the same time.** Generate a separate configuration in Proton for each simultaneous tunnel, give each tunnel a distinct name when importing it, and assign them separately under **Local Network** or **Tailscale Network**. When Proton files specify the same IPv4 tunnel address, Blank VPN & Proxy selects an available address and adjusts the corresponding Proton DNS address. If a second file also duplicates an existing tunnel’s IPv6 address, select **Use IPv4 only for this tunnel** or supply a file with a distinct IPv6 address. [Proton’s multiple-tunnel guidance](https://protonvpn.com/support/wireguard-configurations)

Proton enforces each account’s plan and connection limit across all devices. Devices sharing one router tunnel use a single connection. [Proton VPN plans](https://protonvpn.com/support/proton-vpn-plans) · [Proton router connections](https://protonvpn.com/support/installing-protonvpn-on-a-router)

### Add Mullvad servers

1. Open **VPN Login**, enter your Mullvad account number, and sign in. Select **Save login on this router** to restore sign-in in future WebGUI sessions.
2. Pick a country, city, server and WireGuard UDP port, then choose **Add server**. The default port is 51820.
3. Test the saved server, then open **Local Network** or **Tailscale Network** to assign it. All Mullvad servers added by this router share its registered device key and can use separate relay tunnels at the same time. One router registration occupies one Mullvad device slot. [Mullvad device limits](https://mullvad.net/en/help/using-mullvad-vpn-app#too-many-devices)

Mullvad sign-in obtains a short-lived API token; package updates reuse the saved WireGuard registration. Review your Mullvad account and delete unused tokens or device registrations if shown. Keep the router's active registration. With **Save login on this router**, background maintenance checks the registered key every ten minutes and can restore it if removed. If an older installation saved a separate key for each server, upgrading does not silently replace those keys or delete account devices. Consolidate those profiles onto one registered router key before removing their old account devices; deleted legacy keys are no longer recreated while a working router key exists. [Manage Mullvad devices](https://mullvad.net/account/devices)

If an exit has no recent handshake on UDP 51820, open **Edit** beside that Mullvad server, choose **53**, and select **Save port**. The tunnel reconnects with the same registered Mullvad key. You can run **Test** while routing is off. [Mullvad WireGuard port options](https://mullvad.net/en/help/connecting-to-mullvad-vpn-from-restrictive-locations)

### Test servers

In **Saved VPN servers**, a new server shows **Standby**. Select **Test** to check HTTPS from the router through that server. A passing test shows **Ready**, with latency in the server’s **Ping** column. A failed test shows **Error**. Select **Fail** in the Ping column for details or use **×** to dismiss the result. Routing is configured separately in **Local Network** or **Tailscale Network**.

Use **Ping server** next to a selected Mullvad relay to check ICMP from OPNsense. Saved VPN **Ping All** checks HTTPS through each tunnel without changing row order; **Ping & Sort** places the fastest successful tests first. Pre-add ICMP and saved-tunnel HTTPS times measure different paths and are not directly comparable. **Test** can run with device routing off. A successful VPN test requires HTTPS with traffic observed in both directions on the selected tunnel. A managed WireGuard server also needs a recent handshake. Proxy **Ping All** and **Ping & Sort** check up to two local SOCKS listeners at once through HTTPS; they do not prove client TUN forwarding. For basic SOCKS5 servers, a failed test can also report upstream TCP, SOCKS5 authentication or TLS errors.

## Add proxy servers and subscriptions

The GitHub release includes Mihomo, tun2socks, Xray, sing-box, and the Clash YAML parser. The source build can also use independently installed runtimes. Review [PROXY_SUPPORT.md](PROXY_SUPPORT.md) for formats and protocol coverage.

1. Open **Proxy Login** over HTTPS. Add a single server with **Add a proxy manually**, paste its share link with an optional server name, or import a base64 list, Clash YAML, Xray JSON, or sing-box JSON.
2. For a provider feed, add its direct HTTPS subscription URL. The router follows public HTTPS redirects after validating each destination and reports DNS, TLS, HTTP, timeout, or format errors. The list shows reported traffic allowance, usage, and expiry when the provider sends those fields. Every saved subscription refreshes once after router startup; the optional automatic refresh also runs every six hours. The router restores saved exits before downloading subscriptions, and a failed download leaves assigned servers available for testing. An enabled exit retains its server if a later refresh removes it.
3. To fetch proxy subscriptions through any enabled saved VPN or proxy, including unassigned URnetwork or imported proxies, choose its provider group and server name under **Subscribe through tunnel**, check **Enable**, and press **Save**. New subscriptions, manual refreshes, scheduled refreshes, and the first refresh after boot use that exit. An unassigned proxy runs temporarily for the download. DNS and HTTPS requests use the selected tunnel; if it is unavailable, the refresh fails and the prior server list stays saved. This choice does not change any device routing rule. Turn **Enable** off and save to return subscription downloads to the router's ordinary connection. Tunnel-protected subscription downloads currently use IPv4 origins.
3. Choose **Test** to check HTTPS through a proxy. The **Ping** column shows the result. Manual tests allow a few seconds for a fresh proxy listener and upstream TLS connection. **Ping All** tests up to two proxies at a time and reports passed and failed counts. **Ping & Sort** also tests up to two proxies at a time and orders successful results from lowest to highest latency, with failures last. Press **Stop Ping & Sort** to stop after the active tests. A failed result reports the connection stage; retry it to distinguish a transient timeout from a persistent upstream problem. An HTTPS TLS error means the upstream proxy or target closed the secure connection; it does not indicate that Blank VPN removed the server. Imported servers are enabled by default and appear in the server picker. Assign a server in **Local Network**, **Tailscale Network**, or **Multi-Path Settings** to start its tunnel once routing is enabled. Each subscription supports up to 2,048 entries and 4 MiB.

Use **Edit** beside a saved VPN exit or proxy server. Proxy names default to the imported server name and can be changed independently. In **Name / Group**, subscription servers show their saved group name above the server's display name; manual servers show their own name. The **Server** column keeps the original server name and endpoint visible; renaming keeps the protocol, credentials, core, and connection options. Custom names also appear in routing choices and survive subscription refreshes when the same server configuration returns. Saved VPN servers show their configured **Port** between Status and Ping when that information is available.

Use the far-left checkboxes in either saved server list, then **Remove selected**, to remove several unused servers together. The header checkbox selects all removable servers, including proxy servers on other pages. Review the selected count before confirming. Servers still referenced by routing settings or device rules must be unassigned first. Removing saved proxy servers does not remove their subscription; a later subscription refresh can import them again.

## Update proxy cores

Open **Proxy Login → Core updates and storage** as an OPNsense administrator over HTTPS. The table shows each installed core version and source; **Reload status** retries a failed status read. **Check for update** downloads the approved catalog and its detached signature. The router verifies that signature using the public key in the installed package before accepting a version or archive digest. An available core gets an **Install** action. Approved archives are checked against their authenticated SHA-256, the router’s FreeBSD CPU architecture, reported version, and saved proxy configurations. Core updates retain one rollback version and preserve the bundled baseline. A failed restart restores the prior selection. Proxy exits that depend on the changed core briefly reconnect.

The approved [amd64](src/share/blankvpn/core-catalog.json) and [aarch64](src/share/blankvpn/core-catalog-aarch64.json) catalogs point only to Blank Networks hosted core releases. A mirror workflow checks pinned upstream archive digests and FreeBSD architecture before publishing assets to Blank. The [sing-box workflow](.github/workflows/cores.yml) builds FreeBSD releases from a pinned upstream tag and commit. See [CORE_UPDATES.md](CORE_UPDATES.md) for the update process, offline installation, and rollback.

Saved Mullvad logins, the private subscription catalog, signed core catalog cache, and recovery state use `/var/db/blank-vpn`. Downloaded core binaries use `/usr/local/libexec/blankvpn/updates`, where the dedicated `_blankvpn` worker can execute but not replace them. The storage panel shows actual available space, downloaded core size, catalog size, and a minimum reserve. Staging keeps at least 128 MiB free for settings and runtime state; the reserve is not the router's remaining free space. The bundled cores are part of the package. OPNsense stores saved assignments and WireGuard settings in its normal configuration. The Mullvad registration key is private and persists across package upgrades.

Blank VPN & Proxy can keep selected exits running without an open dashboard. Proxy processes start for exits in use, and a failed start is retried automatically with a capped delay. Unused servers stay in the catalog. The plug-in retains one rollback version per downloaded core and removes obsolete firewall table files after they are no longer loaded. RAM use depends on the selected cores, simultaneous connections, and traffic. The plug-in leaves memory and state-table capacity under OPNsense control.

## Choose routing coverage

Open **Local Network**, check the Ethernet ports or VLANs under **Interface**, choose who should use the rules, then click blue **Save**. Saved settings do not enable routing. Click green **Enable VPN** when ready; it becomes red **Disable VPN** while that scope is enabled. **Tailscale Network** has separate Save and enable controls for exit-node peers. Once enabled, it shows **VPN routing enabled** in place of the enable button. The main home Ethernet port appears first. Local devices need to use OPNsense as their gateway for the policy to apply.

- **Only devices I choose** applies saved policies to individual devices. Select **Add device rule** and enter a reserved IPv4 address.
- **Default Connection** sits below Local routing. It applies to new and other unassigned devices on the selected Local interfaces while Local routing is enabled. Saving only a device name keeps it on the default; choosing an individual route overrides it. Choose local ISP, block internet, one saved VPN or proxy, or Multi-Path with either the local ISP or a saved base exit. A saved direct rule also overrides the default. A base exit can have a backup and Kill Switch. Bare Multi-Path needs a base exit before its Kill Switch can be enabled.
- **Whole-Network coverage** uses one mode for the selected LANs and VLANs. Existing device assignments are saved for when you switch back. Check **Kill Switch** below **Interface** to block internet if the selected exit goes offline. One-exit mode routes IPv4 through that exit and blocks internet-bound IPv6 while the exit is in use. Blocked mode denies internet access on both families. Off restores normal routing. Whole-Network coverage requires a static IPv4 address on each selected router interface. LAN clients can still use DHCP. Blank VPN & Proxy reads the current LAN IPv6 prefixes for Track Interface, Identity Association, SLAAC, and DHCPv6.


| Mode | Internet behavior |
| --- | --- |
| All traffic through one exit | Use one VPN or proxy exit, with a Kill Switch, backup exit, or regular internet fallback. |
| Multi-Path | Use the assigned exits for matching services. With Kill Switch on, unmatched destinations are blocked. A failed exit blocks its assigned destinations. With Kill Switch off, unmatched destinations use the ISP. |
| Whole-Network + Multi-Path | Use a base VPN or proxy for ordinary internet traffic and the assigned exits for matching services. Under Whole-Network coverage, the Kill Switch is adjustable. Per-device combined rules keep it on. |
| Off | Follow the native network policy and bypass Blank VPN & Proxy service routing for the assigned addresses. |
| Blocked | Block internet traffic from the assigned addresses and keep approved local access subject to native firewall rules. |

In **Local Network**, press **Refresh** to see LAN devices. **Tailscale Network** shows exit-node peers and their Tailscale IPs. You can rename a saved device in either page. With local **Whole-Network coverage** and the **Kill Switch** off, use **Bypass VPN** beside a LAN device to use its ISP WAN and direct DNS. **Use network rule** removes the exception. Bypass follows the device’s DHCP reservation. A saved IPv6 address follows the exception while OPNsense can verify it belongs to the device. The device exception is paused when the Kill Switch is on, and is inactive in **Only devices I choose** and **Blocked** mode.

**Select** fills the addresses and MAC where available. The LAN list shows IPv4 neighbors and current Kea or Dnsmasq leases on eligible local interfaces. A **DHCP lease** label means OPNsense assigned the address and has yet to confirm it in ARP. Devices outside your saved coverage appear with setup guidance. Offline devices show an **Offline** badge even before a rule is saved; saved rules stay visible and editable. While Devices and Routing is open, availability updates every 30 seconds without interrupting the selected row or editor. For a matching active Kea or Dnsmasq lease, **Reserve IP and save rule** adds a DHCP reservation and applies the rule. For other devices, create a unique reservation in OPNsense first. Individual Multi-Path rules use the lists in **Multi-Path Settings**.

Local and Tailscale device tables use the same column widths, with **Settings** centered over **Save, Edit, Cancel**. The Local address column shows the device IP without repeating its LAN interface. If a NAS uses two saved MAC addresses for one IP and its protected address is confirmed, the pair does not require a DHCP change merely because both MACs were observed. A warning still appears when another device or an inconsistent DHCP lease claims the address.

**On Demand** is available for individual LAN rules that use one server. A dedicated WireGuard tunnel with a Kill Switch can idle between uses. Whole-Network rules, Tailscale device rules, and base and override exits selected by active Multi-Path rules stay ready. Managed WireGuard exits in those policies use persistent keepalive. Attached OpenVPN and WireGuard services use their OPNsense service settings.

Saving a device route, Default Connection, or Multi-Path list change resets affected router connection states and clears Blank VPN's managed DNS listener caches. The next DNS lookup and connection use the saved policy. Blank VPN cannot clear DNS or socket caches inside a phone, browser, or app; restart that app if it keeps using an old address. Encrypted client DNS may still keep a destination unknown to the router.

Check **Follow DHCP reservation by MAC** on a LAN rule to follow that device’s unique IPv4 reservation on its Ethernet port or VLAN. If you change the reservation, renew the lease. Blank VPN follows the new address during maintenance and resets affected connections. With Kill Switch on, a missing or conflicting reservation blocks public IPv4 on that interface until the identity is confirmed. PF still matches IP addresses; a DHCP MAC reservation does not authenticate the sender or prevent MAC spoofing. Keep the client on OPNsense-managed DHCP with a stable MAC. For protection independent of the client’s IPv4 address, use Whole-Network coverage on its LAN or VLAN.

You can run multiple provider exits together, with up to 32 VPN profiles and eight active proxy exits. A phone can use Mullvad, a TV ExpressVPN, a tablet a proxy, and a Mac NordVPN. With Multi-Path, select a different exit for each service, such as a Japan exit for a custom Netflix list, a USA exit for Hulu, and a China exit for China Rules. China Rules and YouTube use managed snapshots. Hulu and WhatsApp are editable starting presets for custom lists.

Use **Test** beside an active device rule with a base server. The **Ping** column shows the time measured by an HTTPS probe from OPNsense through that server. Click the time to see whether the router observed traffic in both directions from the device. Open a fresh page on the device before running the check.

### Use a base VPN with Multi-Path

Open **Local Network** for LAN and VLAN clients, or **Tailscale Network** for peers using the OPNsense exit node. Each page has its own saved coverage, base server, and Kill Switch. **Whole-Network coverage** applies to every client on the selected local interfaces or to all peers forwarding through the exit node. Choose **Whole-Network + Multi-Path**, select a **Base server**, click **Save**, then **Enable VPN**. Every client in that scope is covered, including clients still missing from the device list. For one device or Tailscale peer, choose **Base VPN + Multi-Path** in its device rule. Set each service's exit under **Multi-Path Settings**. For example, set Chicago as the base, Korea for Netflix and Hong Kong for Disney+. Unmatched IPv4 traffic and ordinary DNS use Chicago. Connected local networks and router access are still governed by your OPNsense rules.

For an iPhone using the R86S as its **Tailscale exit node**, with ordinary traffic on the R86S WAN and YouTube on a Mysterium Trinidad server, use **Multi-Path** on the iPhone’s Tailscale peer rule. In **Multi-Path Settings**, set the fixed **Youtube + (TV & Music)** service's destination to the saved Trinidad server. Enable Tailscale routing in Blank VPN. Choose **Base VPN + Multi-Path** only when a saved VPN should carry ordinary traffic. The iPhone must select the R86S as its Tailscale exit node and send ordinary DNS through the router; traffic that never reaches OPNsense cannot match these rules. After saving, reopen YouTube so new DNS lookups and connections receive the rule.

Multi-Path without a base server uses normal internet for unmatched traffic, so its Kill Switch cannot be enabled. Choose a base server to use Multi-Path with a Kill Switch. This applies to Local and Tailscale device rules and Whole-Network coverage. Existing saved rules with a no-base Kill Switch remain protected until edited; saving one requires choosing a base server or turning the Kill Switch off.

**No VPN or Proxy** and Multi-Path without a base server use the ISP WAN for ordinary traffic and OPNsense's normal Unbound resolver for ordinary DNS. If websites work with a base VPN but fail without one, check DNS before changing routing: in the router shell, run `drill @127.0.0.1 example.com A` and repeat with an affected domain. If Unbound returns `SERVFAIL` while a query to a working WAN DNS server succeeds, open **Services → Unbound DNS → Query Forwarding**, enable **Use System Nameservers**, and apply. Ensure OPNsense has working system or WAN-provided DNS servers. This keeps local hostnames in Unbound while forwarding public lookups through the normal WAN. Multi-Path destinations still use their selected exit's DNS. Recheck the affected domains and websites from the client.

For a reliable normal route on new devices and after routing changes, verify the router's configured system DNS servers individually with `drill @SERVER example.com A`; a valid name should return `NOERROR` and an address. A modem DNS proxy can answer other sites while incorrectly returning `NXDOMAIN` for a valid name. If a WAN-supplied resolver behaves that way, configure two independently reachable system DNS servers under **System → Settings → General**, turn off **Allow DNS server list to be overridden by DHCP/PPP on WAN**, and keep **Use System Nameservers** enabled in Unbound. Confirm DHCP still advertises the router as DNS before applying this on another installation. Then test `drill @127.0.0.1 example.com A`, an affected domain, and both the Local and Tailscale no-base Multi-Path DNS paths. This does not change the DNS configured for a selected VPN or proxy exit.

Every Multi-Path list applies to all devices using Multi-Path, whether they reach the router through local Wi-Fi or Tailscale. The built-in China Rules list stays at the top of the page and shows one combined entry count; select **Details** for the rule breakdown, sources, update status, and host-pattern setting. Custom lists appear below it. When the same phone alternates between them, give both its local device and Tailscale peer a Multi-Path routing mode. Existing lists with an older Local-only or Tailscale-only setting become global on upgrade. Confirm the chosen exit with a fresh connection and the route test; choosing a country does not guarantee a streaming service will omit ads.

With the **Kill Switch** checked, the scope has no direct ISP fallback. If the base goes down, the Kill Switch blocks unmatched traffic. Healthy Multi-Path overrides keep working. If a Multi-Path exit goes down, its matched destinations are blocked. Unmatched traffic keeps using the base and other services keep using their selected exits. With the Kill Switch off on a Local or Tailscale device rule or Whole-Network scope, ordinary traffic may use the ISP during a base outage while healthy service overrides stay up. Domain classification requires DNS visible to Blank VPN & Proxy. Start a fresh connection after changing a service or clearing the client DNS cache.

The VPN and proxy paths use IPv4 egress. A Kill Switch on a LAN device also blocks public IPv6 for that LAN or VLAN because temporary IPv6 addresses cannot reliably be pinned to one device. Approved local IPv6 access can still pass. A known IPv6 address on a routed device is blocked even when its IPv4 failure policy allows WAN fallback. Explicit Bypass destinations use the ISP for IPv4 even when Kill Switch is enabled; other public traffic stays protected. Eligible Bypass destinations may use direct IPv6 only where the IPv6 guard permits it and the WAN has IPv6. See [Routing privacy and verification limits](docs/SECURITY_AND_PRIVACY.md) before making DNS, WebRTC, IPv6, or peer-to-peer safety claims.

To verify both paths from a client, temporarily route `api.ipify.org` to a VPN server in **Multi-Path Settings**, then open `https://api.ipify.org` in a browser or run `curl -4 https://api.ipify.org`. Compare that IP with the result from a separate IP checker such as `https://ifconfig.co/ip`, keeping that second domain out of all destination lists for the test. The first should show the selected service exit and the second should show the base exit. Use new connections and ordinary DNS, then remove the temporary list.

For YouTube, set the desired exit on the fixed **Youtube + (TV & Music)** service. **Test** checks that exit from the router, **Update** pulls a verified repository snapshot, **Download** saves the domains and ranges as text, and **Details** shows counts and source limits. Reopen YouTube after refreshing the client's DNS cache. A successful exit test does not prove client routing: verify the client path with a fresh firewall state. YouTube can use multiple location signals, including device location and account settings. [YouTube location guidance](https://support.google.com/youtube/answer/16604211)

### Assign a Tailscale peer

From the LAN or console, open **VPN → Tailscale → Settings**. Use Tailscale 1.104.2 or newer, enable **Advertise Exit Node** and advanced **Disable SNAT**, and turn off **Accept DNS**. Apply the changes; this restarts Tailscale. Approve OPNsense as an exit node in Tailscale admin and select it on a test client. Confirm numeric-IP internet access and DNS from that client before enabling a Blank VPN & Proxy Tailscale policy. Tailscale SSH to the router does not prove exit-node internet forwarding. [Tailscale exit node setup](https://tailscale.com/docs/features/exit-nodes/how-to/setup)

Blank VPN & Proxy can route Tailscale peers only when their decrypted packets reach the FreeBSD kernel and PF on `tailscale0` with the peer's source address. The **Disable SNAT** switch in os-tailscale 1.4 opts into a kernel path, but [an open upstream issue](https://github.com/opnsense/plugins/issues/5878) reports that it does not pass the no-SNAT flag or register the PF anchor required by that path. Blank VPN registers the PF anchor and checks the daemon's live `NoSNAT` preference. After applying **Disable SNAT** from the LAN or console, run `tailscale set --snat-subnet-routes=false` there if Blank VPN reports that Tailscale is still source-NATing peers. [os-tailscale also reapplies `tailscale up` on service starts](https://github.com/opnsense/plugins/issues/5631), so check Blank VPN's Tailscale readiness after a router reboot or Tailscale settings change and repeat the command if needed. Verify actual `tailscale0` ingress, PF rules and states, NAT, and return packets on the installed plugin version before relying on a Tailscale Kill Switch. Leave Tailscale management settings unchanged during initial diagnosis.

Local Whole-Network coverage does not include Tailscale exit-node clients. In a physical os-tailscale 1.4 test with **Disable SNAT** off and Blank VPN's Tailscale scope disabled, an iPhone selected OPNsense as its exit node and reached the internet through the router's direct WAN address while the LAN proxy remained active. That is a working Tailscale exit node, but it is not a protected Blank VPN route. Confirm the public exit address from the peer itself before claiming VPN or proxy coverage.

In Blank VPN & Proxy, open **Tailscale Network** for connection details, peer IPs, and Tailscale routing controls. Open the underlined setup guide when you need its steps. After confirming the kernel/PF forwarding path, choose **Whole-Network coverage** or **Only Devices I choose**. Choose Whole-Network to set a base or Multi-Path policy for all peers using the exit node. For individual coverage, choose a peer's server in the table and press **Save**, use its **Kill Switch** checkbox, use **Edit** for advanced routing, or use **Add by Tailscale IP**. Online and Offline reflect the router's latest Tailscale peer status.

With **Only Devices I choose**, a peer without an active rule uses the local ISP through the exit node, subject to ordinary OPNsense firewall rules. A paused peer rule has the same default. Other peers' Full, Multi-Path, and Kill Switch settings do not apply to it. The router source-NATs that peer's IPv4 traffic on the WAN. If the WAN has no IPv6 gateway, public IPv6 is unavailable; clients should use IPv4. In a live iPhone test on 0.8.44, pausing its Full rule produced an ISP exit address and successfully loaded both a numeric-IP page and `example.com`; restoring the rule reinstated its VPN route. The FreeBSD PF regression test covers a Full peer, a Multi-Path peer, and an unassigned peer together.

To protect DNS for an exit-node client, add the OPNsense Tailscale IP as a global nameserver in the Tailscale admin console. Enable **Use with exit node** and **Override DNS servers**. Keep **Accept DNS** off in OPNsense Tailscale settings so the router does not refer DNS back to itself. If the live Tailscale preference still reports DNS acceptance, run `tailscale set --accept-dns=false` in the router shell and verify the saved OPNsense setting before a reboot. This override makes every tailnet device depend on this router for DNS while Tailscale is connected. [Tailscale nameservers with exit nodes](https://tailscale.com/docs/reference/dns-in-tailscale#nameservers-and-exit-nodes)

Blank VPN opens TCP and UDP port 53 on the router's Tailscale address to authenticated tailnet peers when the native Tailscale exit node is configured. Protected peers still use their earlier DNS redirect and Kill Switch rules. Confirm the router answers from another tailnet device with `dig @<router Tailscale IP> example.com`; a timeout usually means the Tailscale ingress firewall rule or resolver listener needs attention.

Run a DNS leak test on an assigned client. Confirm its DNS server belongs to the selected VPN or proxy, as well as checking its public web IP. Tailscale's default exit-node DNS can use the router's WAN resolver without passing through Blank VPN's per-device DNS redirect. Browser Secure DNS can also bypass ordinary port 53 DNS; turn it off while testing.

Use **Test base route** to check the selected server, then make a fresh request on the peer and look for bidirectional traffic under its loaded PF rule. If the test names an offline peer, reconnect that device to Tailscale, confirm OPNsense is selected as its exit node, open a new page, and retry. **Ping** beside a Multi-Path list checks the server, while the client request verifies actual egress. IP and CIDR lists work without DNS.

## Route Netflix or another service

1. Open **Multi-Path Settings**. The built-in **China Rules** list is available after install and starts unassigned. It combines domain feeds from felixonmars, China IPv4/IPv6 ranges from gaoyifan, and CN-only GeoSite/GeoIP entries from Loyalsoldier. Passwall is the inspiration for the rule coverage; the updater does not pull from Passwall. Blank's weekly GitHub workflow pulls those upstream data feeds, validates them, and publishes a normalized snapshot in this repository. Router updates download only that snapshot from Blank. **Details** shows the last snapshot time and the next scheduled weekly pull (Monday, 06:00 UTC; GitHub may start the workflow later). The snapshot build retains upstream attribution and license notices under `data/china-rules/`. A failed or unexpectedly small pull leaves the last published snapshot untouched. Blank stores downloaded compressed data in its private runtime directory instead of `config.xml`. The built-in list has capacity for 250,000 domains and 100,000 IP ranges. Custom lists accept up to 50,000 destinations or 8 MiB of input each, with 250,000 destinations or 32 MiB across all custom lists. Lists above the former 1,000-entry limit are stored as compressed, content-addressed files in the router private state directory. The dashboard loads only their counts; Edit and Download fetch the entries when requested. Download a Blank VPN settings backup before restoring an OPNsense configuration snapshot on this installation, because OPNsense config.xml holds the file reference rather than the large list contents. The Blank VPN settings backup includes the contents and supports up to 64 MiB; its restore is bound to this installation. Choose another preset, paste your own domains, or import a plain-text or comma-separated custom file. Lines may include `#` comments. GeoSite regex rules that reduce exactly to a DNS suffix use the existing dnsmasq path. Other exact-name, keyword, and regex hostname patterns are evaluated in **Shadow** mode by default; this observes matches without changing routing. **Route host patterns** opts those patterns into routing through the selected VPN or proxy. The matcher sends DNS through Blank's per-exit resolver, adds IPv4 and IPv6 answers to the selected PF table, and uses the existing table expiry cleanup. IPv6 remains blocked by Blank's tunnel egress guard. If no safe per-exit DNS path is ready, the query fails instead of falling back to the ISP. Existing suffix and IP/CIDR lists continue using their current DNSmasq/PF path.

Blank redirects client DNS over TCP/UDP port 53 to its selected resolver. With Kill Switch enabled, the firewall blocks routed client traffic if the protected tunnel path is unavailable, including IPv6 where that path is not supported. DNS-over-HTTPS and DNS-over-TLS use ordinary client traffic rules; Blank does not inspect encrypted DNS inside those connections. A route explicitly set to **Bypass** intentionally uses the local WAN/ISP.

   | Entry | Matches |
   | --- | --- |
   | `example.com` or `*.example.com` | `example.com`, `shop.example.com`, and other subdomains |
   | `.cn` or `*.cn` | Domains ending in `.cn`, such as `example.cn` and `shop.example.cn` |
   | `*.example.*` | Rejected. Enter a specific suffix, such as `*.example.com`. |
   | `203.0.113.42` or `203.0.113.42/32` | One IPv4 address |
   | `198.51.100.0/24` | An IPv4 range from `198.51.100.0` through `198.51.100.255` |
   | `2001:db8:1234::/48` | An IPv6 range. VPN and proxy routes block its public IPv6 traffic because their egress is IPv4. |

   IP and CIDR entries apply without a DNS lookup. Blank VPN & Proxy normalizes a CIDR to the start of its network. Use a specific prefix to target a range. Use the base VPN setting to cover all internet traffic.
2. Select the destination. Every list applies to local and Tailscale devices that use Multi-Path. You can leave the list unassigned and edit it later. An unassigned list adds no DNS or firewall rules. Edit any list to replace the domains from a file, change its exit, or download the editor contents as a text file.
3. Choose **Multi-Path** under **Whole-Network coverage** on the **Local Network** or **Tailscale Network** page, or enable Multi-Path for selected local interfaces under **More routing options** and assign the Multi-Path mode to devices. Each device assigned Multi-Path uses the same destination lists, whether it is an iPhone, iPad, Mac, or Tailscale peer; its base server and Kill Switch remain that device's own settings. Use ordinary DNS on the managed interface. Restart the test application and refresh its DNS cache. Check the learned address count and confirm the expected path from the client.

Use the **Destination** dropdown beside a saved list and choose **Save** to switch servers without editing its domains. The list keeps its recently learned destination addresses across server changes; existing connections are reset so new ones use the selected route. Reopen the application or start a new connection and refresh its DNS cache to verify the change. Multi-Path can only classify destinations learned from DNS visible to the router or listed explicitly by IP. An application that uses encrypted DNS or cached addresses unknown to Blank VPN can still use its base route or WAN.

For a streaming device whose app keeps using unknown destinations, choose **Multi-Path with a base server or group** for that device. Unmatched internet traffic then uses the base, while other saved Multi-Path lists and explicit Bypass rules still apply. This also changes the path for the device's other apps. If its Kill Switch is off and the base fails, WAN fallback remains possible.

Choose **Bypass (direct internet)** to use the router’s ISP WAN for matching destinations, including when the assigned device has **Kill Switch** enabled. Bypass takes priority over overlapping tunnel lists and its DNS uses Quad9 through the ISP WAN. The separate **Bypass VPN** exception for a device under Whole-Network coverage is paused when that network's Kill Switch is on. **Block internet** denies direct internet, the router's Tor SOCKS listener, and its Tailscale proxy path for the assigned device or network. Local LAN addresses remain available. Because iPhone IPv6 privacy addresses cannot be tied to one IPv4 reservation, a blocked LAN device also blocks public IPv6 for its whole interface. A separate local device deliberately acting as an internet proxy can still relay traffic; block local access too if that must be impossible. Cellular data and other networks on the client are outside the router's control. A matching address is blocked if the router cannot use a direct WAN gateway. A domain entry takes effect when Blank VPN & Proxy sees the client's ordinary DNS request and learns the answer. IP and CIDR entries apply immediately.

Multi-Path forwards matching DNS through the chosen tunnel and uses the regular resolver for other names. Learned IPv4 destinations use the VPN and learned IPv6 destinations are blocked. When the exit is unavailable, known destinations are blocked. Multi-Path classifies DNS-observed IPs. The service resolver filters HTTPS and SVCB address hints for routed domains so clients using OPNsense DNS learn the destinations through ordinary A and AAAA records. Shared IPs, existing connections, encrypted DNS, and endpoints obtained without a lookup visible to OPNsense can affect which connections match. For VPN and proxy lists, an explicit IP or CIDR takes precedence over a DNS-learned match. Two enabled VPN or proxy lists cannot claim overlapping IP ranges. If two services learn the same destination IP, the first saved service rule has precedence. Learned entries are aged out after about a day and relearned from DNS. Mullvad exit IPs may be blocked by Netflix. [Mullvad Netflix guidance](https://mullvad.net/en/help/watching-netflix-with-split-tunneling)

The router saves up to 8,192 recent public IPv4 addresses from active custom Multi-Path lists and restores matching lists after reboot for both Local and Tailscale routing. The snapshot expires after one day. It cannot recover an address that the router never learned, such as one obtained through an app's encrypted DNS. If an app still uses an unknown cached destination after reboot, refresh its DNS or route the device through a base VPN for complete coverage.

## Enable and test the Kill Switch

1. For **Only devices I choose**, give the LAN client a unique IPv4 DHCP reservation and check **Kill Switch** in the device rule. For **Whole-Network coverage**, check **Kill Switch** below **Interface**.
2. Click **Save**, then **Enable VPN**. Confirm the expected public IP from the protected client and start a connection. In a lab, interrupt the selected VPN or proxy while keeping Blank VPN & Proxy enabled. Verify that the existing connection stops and fresh IPv4, IPv6, and public DNS requests fail. As one IPv4 check independent of DNS, run `curl -4 --noproxy '*' --max-time 5 https://1.1.1.1/cdn-cgi/trace` from the client. Confirm approved local access and the expected routing of a client outside the protected scope.
3. Restore the exit and confirm the protected device can reach the internet again. For combined routing, repeat with an override exit. Confirm that its assigned destinations stop working while unmatched destinations keep using the base and other lists keep their selected exits. A checked Multi-Path rule without a base or any assigned destinations blocks internet.

While the Kill Switch is on, firewall guards continuously prevent those clients from using the ISP path. Health checks determine when the dashboard reports an outage and when the entire scope is held closed. Blank VPN & Proxy invalidates affected firewall states when protection is enabled or an outage changes the active rules. This can interrupt sessions in the protected scope. Router management and the transport used to reconnect a VPN or proxy have their own rules.

## Back up and restore routing settings

Open **System Settings → Backup and restore** and choose **Download settings backup**. It saves Local and Tailscale routing settings, device rules and custom labels, paired MAC addresses, pinned device order, Multi-Path lists, groups, and Mullvad server-selection preferences. To restore these settings, turn off Local routing in Local Network. If Tailscale routing is active, use **Turn off Tailscale routing for restore** in this backup section. Select the backup made on this router, click **Preview restore**, then confirm **Restore settings**. Existing tunnels are required. Routing stays disabled so you can review the settings before enabling it.

For a complete router backup, also download the OPNsense configuration under **System → Configuration → Backups**. It contains Blank VPN's native WireGuard and OpenVPN server definitions, keys, names, and the plug-in configuration. As root in the HTTPS WebGUI, enter a password of at least 16 characters under **Saved logins and proxy servers**, then choose **Download encrypted private data**. That second file contains saved VPN sign-ins, proxy subscriptions and nodes, proxy server names, and pending provider registration keys stored outside `config.xml`. Keep both files and the password private. The settings JSON is readable and does not contain login secrets.

To recover the complete setup, restore the OPNsense configuration through OPNsense first, then disable Blank VPN Local and Tailscale routing. In **Backup and restore**, upload the encrypted private data file, enter its password, choose **Preview private restore**, and then **Restore private data**. Review the restored servers and sign-ins before enabling routing. A provider may require a fresh sign-in if its saved token has expired or was revoked. The encrypted file is for saved private data; it does not replace the OPNsense configuration backup. The **Appearance** control under System Settings saves your theme in the browser.

## Upgrade, rollback and removal

- **Upgrade** in a validated lab first. Export the OPNsense configuration, retain the previous package, and verify the new checksum. Use [Update from the WebGUI](#update-from-the-webgui) once signed updates are enabled. Confirm ACLs, the active PF rules, DNS, and both tested exit paths after the upgrade.
- **Roll back routing** by disabling Blank VPN & Proxy from the independent management connection. Review native policy after reload. Existing traffic states can remain until expiry or a targeted state reset. Use the console and OPNsense configuration history if the dashboard is inaccessible.
- **Restore a prior build** with the corresponding configuration backup and previous package. Test the backup restoration and confirm that the plug-in and native object versions agree before enabling routing again.
- **Remove** service rules, device assignments, and profiles after disabling routing. Use `pkg -o DEVELOPER_MODE=true delete os-blank-vpn` so the package checks for remaining managed state. Verify that ordinary firewall routing works and remove manually created DNS, alternate-hostname, and landing-page entries if they are no longer needed. Mullvad devices remain registered until you remove them from your account.
- Native OPNsense backups can contain WireGuard private keys. The local state directory `/var/db/blank-vpn` contains the router-specific account binding key and can contain a restricted pending WireGuard key after a failed onboarding. Preserve it across upgrades and when retrying a registration.

## Release notes

- Native OpenVPN and WireGuard gateway exits for mainstream providers.
- Mullvad sign-in scoped to the WebGUI session.
- Individually selectable proxy exits from pasted servers and HTTPS subscriptions.
- Mihomo protocol adapter, native Xray and sing-box configurations, and a FreeBSD tun2socks bridge.
- Existing Multi-Path, per-IPv4 policies, and fail-closed firewall rules apply to proxy exits.

- Multi-Path for domain suffixes, including the fixed YouTube service and editable custom lists such as Netflix, with normal routing as the base.
- Per-IPv4 kill switches on shared LANs, independent of strict VPN segment mode.
- HTTPS-only Mullvad onboarding, account binding, recoverable registration, and native key-pair verification.
- Scoped DNS, routing, and rollback verification. Review [VALIDATION.md](VALIDATION.md) before using the package on the primary router.

## Contributing to OPNsense

The upstream plugin requirements, current integration gaps, and a draft issue
for the required maintainer discussion are in
[OPNsense plugin PR readiness](docs/OPNSENSE_PLUGIN_PR_READINESS.md).
