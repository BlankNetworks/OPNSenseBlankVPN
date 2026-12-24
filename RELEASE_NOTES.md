## 0.8.194

- Check client DNS and verified HTTPS independently when testing a proxy. A failed test now distinguishes a resolver failure from a proxy that cannot complete HTTPS, including assigned routes.
- Add a root-only command to refresh one saved subscription while preserving pinned routes and the prior catalog on refresh failure.

## 0.8.193

- Make Test All and an individual Test apply the same client DNS and repeated HTTPS checks. A single successful web request followed by failure is marked unstable. Test two proxy servers concurrently to reduce provider connection pressure.
- Provide a root-only proxy-test maintenance command for checking the same server path on a router without the WebGUI.
- In Automatic client DNS, use supported nameservers supplied by the proxy or Clash subscription, including top-level YAML DNS settings. Keep provider DNS on the chosen proxy path, using TCP for a plain IPv4 resolver. Use Quad9 and Google only when no supported resolver was supplied; preserve explicit manual DNS choices across refreshes.

## 0.8.192

- Keep Proxy Login's Test, Edit, and Remove actions in one compact row at phone and desktop widths. Reduce their padding without changing the DNS selector or routing settings.

## 0.8.191

- Show the current client DNS choice in a compact Proxy Login column. Open it to choose Automatic (Quad9 and Google), Quad9, Google, Alibaba, or a custom DNS-over-HTTPS resolver for that saved proxy. The custom field accepts a DNS-over-HTTPS URL or an IPv4 address whose server supports DNS-over-HTTPS.
- Keep Alibaba opt-in. Validate custom endpoints before creating a URnetwork connection, and restart assigned proxy DNS when its selection changes. Bootstrap DNS for the proxy endpoint remains separate.

## 0.8.190

- A destination-only Multi-Path server swap now leaves its saved entries out of overlap validation, including when a managed feed refreshes while the picker is open. Entry edits and changes between a routed server and Bypass continue to check for conflicts. British Streaming's existing domains are preserved when its server is changed.

## 0.8.189

- Start each persistent FreeBSD proxy bridge with a TUN descriptor opened by a short-lived root launcher. The launcher drops to `_blankvpn` before executing tun2socks; the core receives only that descriptor. This fixes saved Mysterium routes that passed a temporary ping test but showed "Selected server unavailable" in Multi-Path after the unprivileged-worker change.
- Tested the descriptor handoff on the OPNsense 26.7 router: tun2socks remained running as `_blankvpn` with the intended TUN open. With the corrected point to point address, both assigned proxy tunnels started; the YouTube San Juan Multi-Path entry became Active and passed at 463.6 ms. The signed package upgrade will confirm that the fix survives installation.

## 0.8.188

- Authenticate first installation with a pinned signing key, a signed installer script, and the signed FreeBSD package repository. Require a detached signature on the approved proxy core catalog before a core update can use its pinned archive checksum.
- Run proxy cores under the dedicated `_blankvpn` account. Root retains TUN creation and firewall setup; workers receive only their required runtime files and device access.
- Use Auto client DNS through the selected proxy by default. Alibaba DNS is available as an explicit per-proxy choice for exits that need it.
- Ask before adding a Tailscale MagicDNS hostname to the OPNsense WebGUI allowed names. State that this integration is independent and is neither made nor supported by URnetwork.
- Include the Tor SOCKS listener recovery and optional Lookout dashboard theme already running on the test router. The dashboard also reports the configured router DNS resolver and keeps its navigation position.
- The 0.8.178 UDP fallback guard remains in place. A conclusive live router recheck of the earlier URnetwork UDP/443 WAN leak is still required.

## 0.8.187

- Keep each VPN and proxy Test All result independent. A failed request no longer stops its worker; transient configuration or proxy slot contention is retried for that server without marking later servers failed.
- Accept FreeBSD on demand TUN cloning and reclaim only down, unaddressed, unowned TUN clones left by a failed proxy startup. This repairs Mysterium routes that pass a temporary test but fail after device assignment. Normalize duplicate proxy choices after resolving saved route IDs, and distinguish unavailable members from actual duplicates.
- Release temporary proxy test slots even if setup fails before a listener starts.

## 0.8.186

- Allow a Multi-Path list to select a saved VPN or proxy group while a provider member is temporarily unreachable. Saving validates the stored tunnel configuration; group health still chooses the active member and blocks traffic when none works.
- Keep servers available in Group Lists after assignment to a device or Multi-Path list. Unassigned Mysterium and Nord servers also appear with VPN group choices.
- Avoid repeating the full destination-overlap scan when an already bound Multi-Path list changes only to another server of the same routing class. Entry edits and Bypass changes still receive the full check.

## 0.8.185

- Show every enabled saved VPN and proxy server in **Subscribe through tunnel**, including unassigned URnetwork and imported proxy servers. Choices use the same provider groups and names as device routing.
- A saved proxy chosen only for subscriptions now uses a temporary loopback SOCKS session during the download. This does not assign the proxy to devices or change their routes. Subscription refresh retains its prior nodes if the selected proxy fails.

## 0.8.184

- Group **Subscribe through tunnel** choices by VPN provider or proxy service and show the same saved server names used in routing selectors. The selected tunnel and subscription routing behavior are unchanged.
- On the R86S, a live ZHS subscription added 21 servers through the selected New York WireGuard tunnel. The subscription DNS and HTTPS flows appeared on `wg1`; its fallback block recorded no packets. A separate WAN request to the same DNS provider belonged to another local device.

## 0.8.183

- Add **Subscribe through tunnel** in Proxy Login with a saved individual VPN or proxy selector, Enable checkbox, and Save. It applies to new subscriptions and manual, scheduled, and boot refreshes without changing device routing.
- Resolve subscription hosts through verified DNS over the selected exit and carry HTTPS through its source-bound VPN firewall route or loopback proxy SOCKS listener. A selected exit that is unavailable fails closed and retains previously saved servers. Tunnel-protected downloads currently require IPv4 origins.

## 0.8.182

- Place existing and newly imported URnetwork HTTPS proxies under **URnetwork** in server selectors, with a **(Proxy)** label. Active proxy routes now take their provider from the saved proxy catalog.
- Hide the credential-bearing URnetwork endpoint hostname in dashboard responses. The private saved endpoint and active tunnel are unchanged.
- The R86S confirmed the new URnetwork New York proxy could return HTTP 200 through its assigned tunnel and play CCTV on Justin iPad. Linfen and Best Available attempts failed the corrected web test; the selected New York group is the verified route.

## 0.8.181

- Require an actual HTTPS web response for Proxy Login **Test**. A China proxy that reaches only a DNS endpoint now reports failure instead of a misleading latency value. Tests cover Google, Example, and Baidu web endpoints so both international and China exits have a representative target.
- This changes test reporting only. The saved route, credentials, and 0.8.180 in-tunnel DNS fallback remain intact.

## 0.8.180

- Show TLS-enabled HTTP proxy entries as **HTTPS** in Proxy Login, including already saved URnetwork entries. Mihomo continues to use its documented `type: http` with `tls: true` transport.
- Add Alibaba's RFC 8484 DNS endpoint as an in-tunnel resolver option for proxy exits where Quad9 and Google are unreachable. Rebuild active proxy workers on update. DNS still uses the selected proxy; Kill Switch and Torrent Mode rules do not change.
- On the R86S, a URnetwork China exit reached Alibaba DNS while requests to Quad9, Google, and ordinary sites failed. Client recovery after installing this release still requires a live test.

## 0.8.179

- Make Proxy Login test an assigned proxy through its saved tunnel and DNS listener. If that tunnel is down, report a failure instead of starting a separate temporary session that could pass while routed devices remain offline.
- Keep temporary test sessions for proxies that have no active assignment. This release does not change saved routes, Kill Switch, Torrent Mode, or provider credentials.

## 0.8.178

- Reject traffic that a selected proxy cannot carry. In particular, an HTTPS proxy must not send iPhone QUIC/UDP directly through the router WAN when All traffic and Kill Switch are selected.
- Show URnetwork HTTPS proxies under URnetwork in routing selectors with a `(Proxy)` label, including previously saved entries.
- Rebuild active proxy configurations after the package update. Live Tailscale exit and WAN verification is required before claiming the leak is resolved.

## 0.8.177

- Add an editable name for new URnetwork connections and separate it from the existing-connection picker.
- Count every URnetwork-hosted connection returned by the account API when enforcing the free plan slot. Explain that a free account can add one hosted HTTPS proxy; new WireGuard and SOCKS5 connections require UR Pro.
- Verified a live HTTPS proxy create in Opera and removed the test entry from both Blank VPN and URnetwork afterward. No URnetwork routes remain on the R86S.

## 0.8.176

- Select matching city search results automatically and keep the location picker usable for a new URnetwork connection.
- Arrange city, location, connection, and VPN or proxy actions in a compact vertical flow. Show the free hosted connection limit before a user attempts to add another connection.

## 0.8.175

- Replace the separate URnetwork VPN and proxy forms with one location and hosted connection picker. Reveal HTTPS or SOCKS5 only after Add to Proxies.
- Reuse an existing hosted WireGuard connection without spending another account slot. Check the free account's shared hosted connection cap and Pro feature enforcement before creating a connection; explain when an HTTPS-only connection cannot become WireGuard.
- Save URnetwork SOCKS5 credentials as a proxy server when available. The free native app VPN remains distinct from hosted WireGuard. Live account traffic still needs verification.

## 0.8.174

- Keep the VPN tunnel, HTTPS proxy, and Host sections visible in VPN Login → URnetwork before an API key is saved. The first two sections explain that an API key is needed to create a connection.

## 0.8.173

- Correct the URnetwork status text so it directs users to the VPN, proxy, and Host sections on the same VPN Login page.

## 0.8.172

- Show separate VPN tunnel, HTTPS proxy and Host sections together under VPN Login → URnetwork. Share the saved account and location choice across both connection actions.

## 0.8.171

- Move URnetwork account and location controls into VPN Login. Let a free or paid account request a hosted WireGuard tunnel or HTTPS proxy; the URnetwork API enforces plan availability. Save the result in VPN Servers or Proxy Servers, respectively.
- Show the FreeBSD hosting limit in the URnetwork Host section. No host process is started on OPNsense. Live account and tunnel traffic checks remain open.

## 0.8.170

- Add Best Available and Auto, Web, or Streaming choices when creating a URnetwork hosted HTTPS proxy. Best Available uses URnetwork's current provider selection; Web and Streaming select its quality and speed windows.
- Keep Strong Anonymization on for hosted proxies. Explain that Post Quantum Encryption requires the native URnetwork client or SDK, and that public node hosting is not managed by this FreeBSD package.

## 0.8.169

- Add URnetwork API-key sign-in and location-selected hosted HTTPS proxies in Proxy Login. Free accounts can import their existing proxy or create one within the provider limit; UR Pro WireGuard import remains in VPN Login.
- Keep the saved API key in private router storage and private backups. Removing it leaves imported proxy routes in place. Account-backed sign-in and routing still need a live test.

## 0.8.168

- Route common STUN/TURN ports through the selected Full or Full + Multi-Path base exit before broad destination Bypass lists. Block these ports when the exit is down and block public IPv6 STUN on current IPv4-only exits. Explicit device Local ISP rules stay direct.
- This addresses the observed R86S case where an iPhone's WebRTC STUN request matched Google Bypass and exposed the home public IP despite a Trinidad All traffic selection. The installed R86S rule order, fresh client WebRTC test, and one-hour routing observation are recorded in `VALIDATION.md`.

## 0.8.167

- Keep newly discovered Local devices and devices saved only with a name on the saved Default Connection. A name-only record no longer excludes the device from the default firewall and Multi-Path DNS rules. Explicit device routes, including Local ISP, still take priority.
- Show the inherited default route in the device row. Add routing and browser fixtures for the name-only case. The routing change is release-tested; an actual newly named client still needs a live check on the R86S.

## 0.8.166

- Label Torrent Mode as IPv4-only in the device editor and help. Public IPv6 is blocked; IPv6 torrent support is planned for a future update.
- Clarify that the per-device policy applies to Local and Tailscale assignments. The live torrent, DNS, and outage checks were on one R86S NAS; other devices and iStoreOS hardware still need their own client checks.

## 0.8.165

- Show a concise status for a saved two-MAC device: the selected server remains in Server, while Routing reports whether its tunnel is active. The Torrent Mode and Kill Switch columns retain their own controls.
- Do not treat a Hostwatch-only sighting of a second MAC as a competing DHCP or ARP claim. Keep real address conflicts visible.
- Record the ten-minute NAS Torrent Mode WAN, tunnel, and LAN capture in the validation log.

## 0.8.164

- Give Local and Tailscale device tables the same column widths and center **Settings** over **Save, Edit, Cancel**. Keep Test and other secondary actions in the space to the left. Remove the redundant LAN interface name from each Local address cell.
- For a saved two-MAC device with a confirmed protected address, omit the generic DHCP conflict prompt when only its two approved MACs claim that address. A third device or mismatched address still shows a specific DHCP conflict warning. No route or DHCP reservation is changed by this update.
- On the R86S, NAS `10.0.0.206` had an active protected PF pass and Kill Switch block, with the saved two-MAC rule and primary DHCP reservation. The earlier prompt was caused by the approved pair appearing as two address claims in device discovery. No user DHCP action was required for that observed state.

## 0.8.163

- Align Local and Tailscale device tables, center Availability over Online/Offline, and label the row controls **Settings**. Click the underlined **Torrent Mode** or **Kill Switch** heading for the routing behavior and bypass rules.
- Add **Choose routing** beside VPN Service and Proxies to open Local Network directly.
- On a fresh installation, preselect LAN while routing, Tor, and Tailscale routing remain off. Mullvad is the initial VPN service; China Rules, Youtube + (TV & Music), Apple, and Google remain the built-in Multi-Path lists. Saved Default Connection choices, including Multi-Path, are retained on upgrades and in signed backups.
- UI behavior passed the four browser fixture widths. The new release has not yet had a router reboot or power-loss test.

## 0.8.162

- Leave Test result cells empty until a VPN, proxy, or device test runs. The Test button remains visible without a dash beside it.
- On the R86S, active Debian torrent peer packets from the NAS were observed in both directions on the Netherlands tunnel with Torrent Mode enabled. No direct WAN NAT state for the NAS appeared during the sampled run. Tunnel-outage and client IPv6 checks remain open.

## 0.8.161

- Add per-device **Torrent Mode** to Local Network and Tailscale Network for **All traffic** routes. It forces Kill Switch on, ignores every direct-ISP Bypass list for that device, and uses a separate tunnel-only DNS listener. China Rules and every other device's routing stay unchanged.
- Align Local and Tailscale device columns as Device, Address, Availability, Server, Routing, Torrent Mode, and Kill Switch. Test shows no placeholder before a result. Torrent Mode is unavailable for Multi-Path, local ISP, and Block internet routes. Saving the change retires the device's old connections so a previous WAN Bypass state cannot persist.
- Record the NAS BitTorrent direct-WAN finding and require a controlled retest before claiming leak protection.

## 0.8.160

- Bind the router public IP lookup to its WAN address. FreeBSD could not connect when the lookup was bound to the WAN interface name on the R86S.

## 0.8.159

- Show the router's WAN public IP beside the dashboard title. If it cannot be verified, show the router's local LAN IP instead. The WAN lookup is bounded and does not delay saved settings or routing controls.
- Add Update buttons to the Apple and Google built-in Multi-Path lists. Each pulls a checksum-verified base list from this repository while preserving selected routes, additions, and exclusions.

## 0.8.158

- Keep China Rules, Youtube + (TV & Music), Apple, and Google in that order as editable built-in Multi-Path lists. Preserve existing Apple and Google exit selections during upgrade.
- Remove generic Apple destinations from the hosted China snapshot while retaining `apple.cn`, `apple.com.cn`, and `icloud.com.cn`. Include the requested Apple domains and IPv6 ranges in the Apple default.
- Add downloadable British Streaming, Netflix, and USA Streaming custom list files to the repository.
- Retry Tor's exit check through a fresh isolated circuit when the first check stalls, and restart an enabled Tor service if maintenance finds it stopped.

## 0.8.157

- Keep explicit destination Bypass active with Kill Switch enabled. Only matching destinations use the ISP; other public traffic remains on the selected route or is blocked when it fails.
- Use the same learned Bypass table for DNS and firewall rules, including managed streaming exclusions and China Rules matching. This restores domain Bypass for protected devices.

## 0.8.156

- Device route saves show success as soon as OPNsense finishes the protected apply; the full dashboard refresh continues in the background.
- A newly selected live proxy gets one bounded retry when its SOCKS listener is ready before upstream DNS or TLS. A new WireGuard route gets one protected retry if its first handshake and HTTPS attempts are still settling. Failed routes still report failure; no ISP fallback is used by these tests.
- The British TV Local and Tailscale validation, including the saved terminal CDN hostnames and inline Deeper DNS finding, is recorded in `VALIDATION.md`.

## 0.8.155

- Convert existing managed Netflix lists to ordinary editable lists on upgrade, preserving entries and the selected exit. Fresh installs do not add Netflix automatically; its list can be edited or removed and no longer receives repository updates.
- Permit an edit that removes an existing overlap, even when another older overlap remains. New conflicting entries are still rejected with exact Details.
- Keep China Rules and YouTube as editable repository backed lists. Preserve current routing assignments during migration.

## 0.8.154

- Add persistent **Edit** controls for the fixed China Rules, YouTube, and Netflix lists. Repository snapshots remain the base, with exact user additions and exclusions layered on top. Updates and settings backups preserve the edits; Download exports the effective entries.

## 0.8.153

- Show the exact conflicting domains or IP ranges and both list names under **Details** when a Multi-Path save is rejected. Preserve existing routes until the overlap is resolved.

## 0.8.152

- Keep China Rules, Youtube + (TV & Music), and Netflix in fixed order with their own names, counts, details, and update actions, even when saved names are stale. Refresh the dashboard asset URL so browsers load the corrected page.
- Keep Hulu as an editable preset, replace the redundant WeChat preset with WhatsApp domains, and document how current IPs are learned without routing broad shared Meta ranges.

## 0.8.151

- Keep the new PF exclusion prefixes out of the **learned addresses** count. That count now reflects DNS-learned destinations instead of showing the 34,297 static YouTube and Netflix exclusions as learned China Rules entries.

## 0.8.150

- Correct PF table-file syntax for managed streaming exclusions. The 0.8.149 package could save the three fixed Multi-Path lists but could not reload its firewall policy on FreeBSD. Upgrade to 0.8.150 before using those routes.
- Validate the exclusion file format with FreeBSD's PF parser in the release checks.

## 0.8.149

- Add fixed **Youtube + (TV & Music)** and **Netflix** services after China Rules. YouTube carries its eight existing domains and 34,257 public IPv4/IPv6 CIDRs. Netflix carries 243 domains and 40 public CIDRs, including the eight existing preset domains. Remove both from the custom list presets.
- Bundle checksum verified snapshots for fresh installs. Give all three fixed rows **Test**, **Update**, **Download**, and **Details**. Preserve existing YouTube and Netflix list destinations on upgrade and include all managed assignments in routing backups.
- Exclude assigned streaming prefixes from China bypass PF tables so broad China ranges cannot override a selected streaming route. Both streaming lists are user supplied; shared or stale addresses may route unrelated traffic.


## 0.8.148

- Add Local Network Default Connection for new and unassigned devices, with explicit device rules taking priority. Support local ISP, block internet, VPN/proxy, Multi-Path, a base exit, optional backup, and Kill Switch where applicable.
- Reset affected connection states on saved route and Multi-Path changes, then clear Blank VPN's managed DNS caches. Client and application caches remain outside the router's control.

## 0.8.147

- Put public Tor exit hosting back on TOR Login and remove the separate Exit Node Settings tab. Tor client routing, SOCKS5 access, updates and independent hosting controls now share one page without changing saved relay settings.
- Clarify that a volunteer Snowflake proxy is distinct from a public Tor exit relay. No Snowflake host switch is offered without verified router packages and network operation.

## 0.8.146

- Add Exit Node Settings after TOR Login and move public Tor exit relay hosting controls into Hosting Settings. Keep Tor client routing, SOCKS5 access and component updates on TOR Login. This changes dashboard placement only; existing Tor settings and relay behavior remain saved.
- Document why Mysterium, Nym and URnetwork public exit hosting is not offered as a router control until their node software, provisioning and platform requirements are implemented and verified.

## 0.8.145

- Preserve bounded Multi-Path DNS-learned destinations on disk and restore only current, public IPv4 destinations after the router's guarded firewall routes are installed on boot. Local and Tailscale Multi-Path share the restored table. Expire the snapshot after one day and reject stale, changed, private, or oversized entries.
- Preserve the live learned table before a package upgrade and restore it afterward if the firewall reload removes entries. This addresses clients that retain Googlevideo IPs in their own DNS cache while the router restarts.

## 0.8.144

- Reconcile saved VPN, proxy, and Multi-Path group routes after every boot, even when a persisted health record has not changed. Rebuild the firewall only after tunnel processes have been reconciled.
- Probe a failed active group member on every maintenance pass. Start and verify the next selected proxy member in the same pass when possible; keep the route guarded if no member is ready. Preserve the selected healthy member and ordered all-down recovery cursor.
- Refresh each saved proxy subscription once after reboot, including feeds without periodic auto-refresh, after restoring assigned routes. Retain saved exits if a refresh fails.

## 0.8.143

- Make Night Mode status text, warning panels, failure labels, links, and form control boundaries readable against dark surfaces. Add browser contrast checks while retaining the existing layout and palette.
- Put the SSH installer and direct amd64/ARM64 package links at the top of the repository README. Add a Chinese installation and setup guide linked beside the English documentation.

## 0.8.142

- Fix the TOR Login **Check for updates** and status controls. Configd now invokes the Tor update worker with PHP explicitly, including its background installer, so the package file's execute bit cannot prevent a response. The package check itself still changes no Tor packages.

## 0.8.141

- Test up to six native VPN routes and four proxy servers concurrently, with separate limits for managed VPN proxy sessions and isolated temporary proxy listeners. Wait briefly for a busy test slot or a short configuration operation before marking a test unverified.
- Make **Add a proxy manually** and **Core updates and storage** clearly blue and underlined. **Check for update** compares installed core versions with Blank's approved catalog and exposes **Install** for a newer core.
- Publish a pinned sing-box 1.14.7 update for FreeBSD amd64 and aarch64. Keep the bundled 1.14.4 version available for rollback. Increase the core staging reserve to 128 MiB and fix the root CLI updater on OPNsense installations without the PHP POSIX extension.
- Keep Tor's built-in route and SOCKS endpoints as the documented paths for `.onion` browsing; a generic saved SOCKS proxy would not preserve the dedicated onion DNS behavior.

## 0.8.140

- Make Enable TOR the one control for Tor routing plus LAN and Tailscale SOCKS5 access. The LAN listener accepts only the configured LAN IPv4 subnet; the tailnet forward targets Tor's router-only listener and is restored after reconnects. Turning Tor off removes both network paths without changing exit hosting.
- Remove the separate LAN access control and manual Tailscale Serve command from TOR Login. The page continues to show each network's actual SOCKS5 endpoint and access status.
- Include the 0.8.139 proxy test improvement in the router's next single-package upgrade.

## 0.8.139

- Test an assigned proxy through its verified live SOCKS listener instead of opening a second provider session. For an unused proxy, retry one failed cold temporary-listener check after a short warmup.
- Show a router/API test error as Error and count it as unverified, rather than claiming the proxy failed. A completed HTTPS probe that cannot connect still reports Fail.

## 0.8.138

- Give the dashboard blue accents a little more saturation in light and dark appearances. Navigation, primary buttons, links, focus outlines, and the online/offline divider share the adjusted palette.

## 0.8.137

- Name every connection test action Test across Multi-Path, saved VPNs, proxies, and the Mullvad server picker. Test results retain the same latency and failure behavior.

## 0.8.136

- Probe the active member of each routed server group every maintenance minute, including proxy groups without a device-wide Kill Switch. A failed probe moves to the next saved member and resets affected Multi-Path connections while destination guards block any gap.
- Add Tor component update controls to TOR Login. Check the configured OPNsense repository for os-tor and tor, display installed and available versions, and install only a plan limited to those two packages. A Tor update briefly interrupts Tor routes and SOCKS access.

## 0.8.135

- Save a Multi-Path group selection without a firewall or DNS rebuild when that group already uses the installed exit. Route changes still apply and verify before the Save action completes.
- Reset affected Local, Tailscale, and whole-network Multi-Path connection states when a selected group member fails, so new connections follow the next healthy member.

## 0.8.134

- Make all-down group recovery checks follow the saved server order. The router starts after the last active member, holds a failed candidate until its health check actually runs, and then advances to the next. Keep protected traffic blocked while no group member works, without ISP fallback.
- Explain sticky group selection, wraparound, recovery checks, and Kill Switch behavior on Group Lists and in the setup guide. The R86S Chicago 1 to Chicago 2 live failover result is recorded in `VALIDATION.md`; a full five-member outage still needs a controlled live test.

## 0.8.133

- Show one combined, compact China Rules entry count in the Multi-Path row. Move the domain and IP breakdown, source and update information, host matching explanation, and its optional control into Details. Keep update failures visible in the row without exposing the full error until Details is opened.

## 0.8.132

- Keep the built-in China Rules list at the top of Multi-Path, with saved custom lists beneath it, including while a new list is being saved.

## 0.8.131

- Retry one transient Mysterium connection-limit response using the new server's own key. When the account is truly at its simultaneous session limit, explain that a provider session must be disconnected or allowed to expire. Existing saved nodes and their credentials remain in place.
- Avoid resetting every Multi-Path client connection when switching a service between two configured secure exits. New connections use the new destination; existing sessions can finish on their prior exit. Domain edits, bypass changes, and fail-closed transitions still reset affected connections.
- Show a saved Multi-Path destination promptly after router confirmation, and recover the saved result after an interrupted WebGUI response. Allow longer for the router to apply the change without leaving the page stuck waiting for a full dashboard refresh.

## 0.8.130

- Refine the existing dashboard without changing its navigation or color palette. Give panels and tables clearer spacing, improve active tab and input focus states, and make device rows easier to scan on narrow screens. Respect reduced-motion settings.

## 0.8.129

- Send Multi-Path service DNS through each selected exit's dedicated listener on both Local and Tailscale networks. Native WireGuard exits now use their reserved DNS source ports, so the firewall permits the queries instead of leaving the client waiting for answers. Proxy exits use their own DNS listeners in each network scope.
- On the R86S, the Channel 4 iPad app played through the British TV Multi-Path list and the London tunnel after the DNS fix and a Wi-Fi reconnect. Routing all iPad traffic through London also played; the earlier Multi-Path attempt showed repeated unanswered app DNS queries. Local and Tailscale DNS queries were verified through the London and Mysterium proxy listeners. Existing client DNS and connection caches may require a Wi-Fi reconnect after upgrading.

## 0.8.128

- Refresh only the active VPN, proxy, and Tailscale panels after dashboard updates, and reuse the sorted server choices while rendering device rows. This reduces interface work after saves and tunnel changes without skipping router apply checks.
- Show saved server names, groups, and removed Multi-Path lists as soon as the router confirms the change; refresh the remaining status in the background. Keep large list saves visible while the router works and show preparation feedback for downloads.

## 0.8.127

- Store large custom Multi-Path lists as compressed, content-addressed files in the router's private state directory. Keep only a reference in OPNsense configuration and return counts rather than full lists in the dashboard. Existing small lists continue to work.
- Accept up to 50,000 destinations or 8 MiB per custom list, and 250,000 destinations or 32 MiB across all custom lists. Generate chunked DNS rules for large lists. Download and edit full lists on demand.
- Include large lists in signed settings backups, raise the backup limit to 64 MiB, and retain prior files for configuration rollback. Show a saved list as soon as the router confirms the save and release the editor while its dashboard refresh continues.

## 0.8.126

- Rebuild a missing protected WireGuard probe route on the next maintenance cycle when the peer handshakes after the previous rebuild. This shortens recovery after an endpoint outage while retaining the Kill Switch until an HTTPS probe confirms the tunnel path.
- Keep the four-minute fallback rebuild for missing probe routes without a newer handshake. The live recovery retest and its observed delay are recorded in `VALIDATION.md`.
- Show a Multi-Path list in Services as Saving while its request is running, then show the saved list immediately after the router confirms it. Refresh routing status in the background so a slow full-dashboard response no longer hides a successful save.

## 0.8.125

- Bring the relevant editor into view when Edit opens a device rule, device name, saved server group, or Multi-Path list. The editor is ready for typing without searching the page.

## 0.8.124

- Local and Tailscale device server menus start with one `Local ISP (No VPN or Proxy)` choice, followed by `Block internet`, saved servers, and groups. Remove the duplicate `Choose a server` row without changing the saved routing modes.

## 0.8.123

- Add separate packages and signed update catalogs for OPNsense Community Edition 25.7 and 26.1 on FreeBSD 14, alongside 26.7 on FreeBSD 15. Each series has amd64 and aarch64 packages with its own PHP, Python, and Dnsmasq dependencies.
- Use the older OPNsense firewall NAT registration methods when required, and run the PHP code on the PHP 8.3 runtime used by 25.7 and 26.1. The 25.7 package uses Python 3.11; 26.1 and 26.7 use Python 3.13.
- Reset managed client states across interfaces with FreeBSD 14 PF's `-M` option on older routers; retain the extra pre-NAT reset on FreeBSD 15.
- Keep installer and in-dashboard updates pinned to the router's exact OPNsense series and package ABI. CI checks package installation and bundled core execution on FreeBSD 14.3 and 15.1 for both architectures. Live routing and Kill Switch behavior on older OPNsense builds still require device testing.

## 0.8.122

- Let Local and Tailscale device rules turn the Kill Switch off in Base VPN + Multi-Path, including the inline device checkbox. With it off, a failed base tunnel sends ordinary traffic through the configured ISP WAN. A failed Multi-Path exit still blocks its matching destinations. Existing checked rules remain checked on upgrade.
- Keep protected and unchecked combined devices on separate DNS listeners. Unchecked devices use WAN DNS only during base fallback; checked devices retain protected DNS and fail closed.
- Return Local and Tailscale device Test latency through a read-only ping path without waiting for health updates or client connection diagnostics. The result measures the router route, not a client public IP check.
- Keep Tor base routes protected: the router rejects a Tor base with the Kill Switch off.

## 0.8.121

- Keep proxy client DNS inside the selected proxy while using two independent DNS-over-HTTPS resolvers. A reachable Trojan proxy could browse by IP but strand its Kill Switch protected clients because its sole Cloudflare DNS endpoint timed out. Existing active proxy slots restart once on upgrade to load the new DNS configuration.
- Include a public A-record response from each proxy's own DNS listener in periodic health checks. A failed DNS path closes the protected route, and a failed proxy is checked again on the next maintenance minute for recovery.
- Keep Tor's separate proxy DNS configuration unchanged.

## 0.8.120

- Keep each Multi-Path domain list's learned destination table when switching its VPN or proxy server. Previously a server switch started an empty table, so cached app connections could leave through the base route or WAN until DNS learned those addresses again.
- Migrate addresses from the prior exit-specific tables into the stable table during the first DNS reconciliation after upgrading. Existing sessions are still reset when a list destination changes.

## 0.8.119

- Close a Block Internet bypass through the router's Tor SOCKS listener. Blocked Local, Tailscale, and Whole-Network rules now deny the router's Tor SOCKS port, its Tailscale SOCKS forward, and tailnet destinations before local exceptions; keep other local LAN addresses available.
- Include blocked LAN devices in the interface-wide public IPv6 guard, since iPhone privacy IPv6 addresses cannot be tied to one IPv4 reservation. Verify the new proxy guards loaded before applying a routing change.
- Clarify that router rules cannot stop a phone's cellular connection or a separate local device deliberately relaying internet traffic.

## 0.8.118

- Disable the Kill Switch control when Multi-Path has no base server, for Local and Tailscale device and Whole-Network rules. The router rejects new no-base Multi-Path saves that request Kill Switch and keeps existing protected rules active until edited.
- Keep the Kill Switch available when a base server is selected. Explain the requirement in the routing screens and setup guide.

## 0.8.117

- Rebuild missing protected WireGuard probe paths on the next maintenance run after a Kill Switch protected peer reconnects. Keep clients blocked until a source-bound probe succeeds, then restore their saved tunnel route. Limit repeat rebuilds and retain the scheduled fallback for other exits.
- Record the live Justin iPhone Kill Switch outage and recovery test in the validation plan. A repeat outage after installing this fix is required before 1.0 readiness is confirmed.

## 0.8.116

- Give OpenVPN upload and manual setup room to read and edit on narrow and wide screens. Group the manual connection, authentication, advanced, and certificate fields without changing saved tunnel behavior.
- Keep Tor as an independent Local, Tailscale, or Multi-Path route. Omit it from Group Lists and reject new group membership on the router.
- Clarify that Package updates checks the signed Blank Networks repository and installs over the current package while retaining router settings.

## 0.8.115

- Add OpenVPN client setup in VPN Login. Upload a provider `.ovpn` profile first, or use the complete manual form for server, port, transport, provider DNS, credentials or client certificate, CA, TLS key, ciphers, certificate name, MTU, renegotiation, and keepalive. The selected VPN service appears with the saved server in routing lists.
- Create an OPNsense OpenVPN client, assigned interface, and nondefault IPv4 gateway together. Saved OpenVPN exits use the existing Local Network, Tailscale Network, Group Lists, Multi-Path, DNS, and Kill Switch routing. On removal, verify ownership before deleting only Blank VPN's native client, trust entries, interface, and gateway.
- Reject unsafe or unsupported `.ovpn` directives, require server certificate verification, and keep profile uploads on HTTPS. OpenVPN does not take over the router's default route or global DNS. Existing OPNsense OpenVPN gateways can still be attached.

## 0.8.114

- Make fresh installs resolve missing Dnsmasq, PHP cURL, Python, and os-tor packages from the router's signed OPNsense repository before installing Blank VPN. Inspect the package plan first and stop if it would upgrade or remove existing router packages. Save a protected OPNsense configuration backup before installing any dependency.
- Keep manual package instructions clear that `pkg add` requires these dependencies to be installed already. Existing installations with all dependencies are unchanged by this installer step.

## 0.8.113

- Accept the `os-tor` dependency already declared by the package when verifying an update. This fixes the package-only updater rejecting a valid signed release before installation.

## 0.8.112

- Preserve custom device names, paired MAC addresses, and pinned order in routing settings backups. Add a separate encrypted export and restore for saved provider logins and proxy data; a complete router recovery also requires the OPNsense configuration backup.
- Keep a paired-MAC device Online when either MAC is observed. Separate online and offline devices with a blue line in both Local Network and Tailscale Network.
- Let users dismiss successful save and update messages with the × control.
- Apply Multi-Path destination lists consistently to devices using Multi-Path on Local Network and Tailscale Network without changing their saved base routes.

## 0.8.111

- Let foreground saves wait briefly for another Blank VPN operation to finish, instead of immediately failing with an operation-busy error. Scheduled maintenance still skips a busy lock.
- Save Local and Tailscale device pins in the router configuration so they survive refreshes, browsers, and package updates. Existing browser-only pins move into router configuration when a pin is next changed.
- Show the same Device, Address, Availability, Server, Routing, and Kill Switch columns for Local and Tailscale devices. Change a device Kill Switch in its row and press Save; Base VPN + Multi-Path still requires it. Availability continues to refresh without rebuilding focused rows.

## 0.8.110

- Remove the duplicate Tailscale online count beneath Devices and routing rules. Keep the device, rule, and online totals together in the section heading and refresh them when peer availability changes.

## 0.8.109

- Keep Tailscale's active routing page free of Disable buttons while providing a restore-only **Turn off Tailscale routing** control in System Settings. Backup preview now correctly waits for both Local and Tailscale routing to be off.

## 0.8.108

- Make every Multi-Path destination list apply to all devices using Multi-Path, whether their traffic arrives through Local Network or Tailscale Network. Upgrade older lists with a saved network restriction to the shared scope.
- Remove the per-list routing selector and Ethernet setup shortcut. Show a fixed **Routing: Local / Tailscale** label, keep the selected server in the Server column, and omit interface names from each list’s routing status.
- Show Tailscale routing status instead of a Disable VPN button once enabled. Remove Disable from active Tailscale device rows; previously paused rules can still be enabled.

## 0.8.107

- Allow every configured saved proxy slot, including slots 12–19, to pass the managed gateway and protected route checks. A running Mysterium exit in slot 12 could previously be marked unusable by the firewall and leave a Multi-Path destination blocked.
- Clarify that a phone alternating between local Wi-Fi and a Tailscale exit node needs **Local and Tailscale** on a shared Multi-Path list. A geographic exit routes traffic but does not itself guarantee that a service will suppress ads.

## 0.8.106

- Label the second device MAC field **MAC address 2** and show **Optional** inside its input. Keep the observed second MAC available as a suggestion.
- Reserve a stable space for Test and its result in Local and Tailscale device rows. Keep Save, Edit, and Cancel together at the far right so the controls stay in place as tests appear or update.

## 0.8.105

- Reset a busy device’s firewall states with two source-scoped PF commands instead of refusing a router with over 2,000 total states or a device with over 128 sessions. This fixes failed NAS route saves and allows the rollback path to finish when a later apply step fails.
- Simplify the Local and Tailscale device editor: label, IP, MAC 1, optional MAC 2, IPv6, then routing mode and its applicable server. Hide the already known interface when editing a discovered device, remove the extra second-MAC button and the long Multi-Path hint.

## 0.8.104

- Let a two-port NAS with one observed IPv4 address explicitly pair its two MAC addresses, reserve the port with the active DHCP lease, and save one device route. Keep routing blocked when an unknown third MAC or mismatched reservation claims the address.
- Put Test and its result to the left of Save, Edit, and Cancel on Local and Tailscale device rows. Show “VPN routing enabled” on Tailscale when active, as on Local Network.
- Put Multi-Path Download as an underlined link below each service name and keep Ping, Edit, Remove, and any Update control together without horizontal scrolling. Show “No base server” only once in a Multi-Path device selector.

## 0.8.103

- Keep Local Network and Tailscale Network device lists compact: sort by device or numeric IP address, pin a device in this browser, keep offline devices at the bottom, show total devices, saved rules, and online devices, and put Save, Edit, Cancel, and Test on one row. Remove the separate device Ping column. Put Multi-Path list actions on one row as well.
- Let the device row selector choose a saved server, No VPN, or Block. For a Multi-Path rule, selecting a server sets its base VPN while preserving the destination lists; selecting No base server removes only that base. Remove the redundant Services count from VPN device-assignment details and clarify the Tor loopback endpoint as router-only.
- Allow a single LAN device rule to name two MAC addresses sharing one reserved IPv4 address, for example two ports on one NAS. Keep both MACs in routing backups and quarantine the pair if DHCP reservations or observed owners conflict. A rule still needs at least one valid DHCP reservation; OPNsense firewall routing remains IP-based.
- Give device saves longer to complete and distinguish a saved rule from a failed dashboard refresh. Preserve the edit draft when the router does not confirm a save.

## 0.8.102

- Keep TLS 1.3 available in protected WireGuard health probes while using an X25519 key exchange to avoid oversized ClientHello packets on paths with a smaller MTU. A Proton tunnel that handshakes and carries traffic can otherwise show Fail when the router's probe receives `Message too long`.
- Confirmed on the R86S that the Canada Proton tunnel completed a handshake and protected HTTPS returned 200 with this probe setting. The firewall recorded bidirectional traffic through the selected WireGuard interface.

## 0.8.101

- Read a selected WireGuard `.conf` file again when importing or replacing a tunnel, so stale text in the form cannot override the uploaded file.
- Show the selected file's PrivateKey length without revealing the key. A five-character placeholder is identified before upload; users can choose a fresh complete configuration.
- Let pasted configuration text take precedence when edited after file selection. Keep both upload paths covered by browser fixtures.

## 0.8.100

- Accept WireGuard key lines copied with harmless Unicode whitespace, hidden format marks, surrounding quotes, or omitted Base64 padding while preserving the same decoded 32-byte key.
- Distinguish a missing PrivateKey or PublicKey from an invalid one and report only the normalized character count. No key contents are included in errors or logs.
- Keep Tor's SOCKS5 host and port side by side with their values aligned below on Local Wi-Fi and Tailscale, including narrow screens.
- Refresh the dashboard CSS and JavaScript asset version for this release so Multi-Path Ping shows only the server name and latency or Fail, without a stale HTTPS label.

## 0.8.99

- Identify whether a pasted or uploaded WireGuard configuration has a missing or malformed PrivateKey, PublicKey, or PresharedKey, without displaying key material. Keep the complete text in the form after a failed import so it can be corrected or replaced with the downloaded `.conf` file.
- Verify in the browser fixture that a pasted Proton configuration, including both key fields and IPv4-only `AllowedIPs`, reaches the router API unchanged.

## 0.8.98

- Import Proton WireGuard files that advertise IPv6 in AllowedIPs but provide only an IPv4 tunnel address. Configure the tunnel for IPv4 only and explain the Kill Switch needed to block IPv6 fallback.
- Remove Disable and Enable actions from saved VPN and proxy server rows. Let Remove retire an unused proxy exit before deleting its node.
- Show test latency in milliseconds without an HTTPS prefix. Test saved groups and Multi-Path group destinations in order, stop on the first working server, and show Fail if all members fail.

## 0.8.97

- Show separate Local Wi-Fi and Tailscale SOCKS5 endpoints in TOR Login for any SOCKS5-capable app, including access status, host, port, credentials, and a short Blank Browser example. Label the loopback address as router internal only.
- Add an explicit LAN access control that binds Tor's existing SOCKS port to OPNsense LAN and accepts only the configured LAN IPv4 subnet in Tor's SOCKS policy. Keep the Tailscale Serve forward separate and tailnet-only.
- Confirm DuckDuckGo's HTTPS onion through the router and a Tailscale-connected iPhone in Blank Browser Standard and Private tabs. With the SOCKS forward disabled, fresh browser requests in both tabs failed instead of connecting directly. A router reboot restored the LAN listener, Tor access policy, and Tailscale forward; router requests through both SOCKS endpoints reached the onion after Tor established their circuits, and the iPhone loaded it again in both tab modes. The LAN port has no carrier, so a Wi-Fi client test remains open.

## 0.8.96

- Add TOR Login after Proxy Login. Enable the OPNsense Tor client independently of exit hosting, check the Tor exit from the router, and select its route for local devices, Tailscale peers, Group Lists, and Multi-Path.
- Show Tor bootstrap progress and relay-port reachability from Tor's control port, with a refresh button. Explain automatic circuit selection and why an exit relay cannot report a trustworthy count of connected people.
- Use the native os-tor plugin for exit hosting. Require an explicit acknowledgement, public IPv4 address, contact, relay port, and bandwidth. Restrict the exit policy to IPv4 TCP ports 80 and 443, and open only the selected inbound relay port on OPNsense. The upstream modem still needs a port forward; Blank VPN cannot verify outside reachability.
- Require a Kill Switch when Tor is chosen as a base or device route. Tor supports TCP streams; unsupported traffic must not fall back to the ISP when the Tor route fails.
- Clarify the difference between **Multi-Path** with normal R86S WAN traffic and **Base VPN + Multi-Path** with a saved VPN base. Explain that a Tailscale peer needs its service list to apply to Tailscale.
- Default new Multi-Path destination lists to **Local and Tailscale**, while preserving the saved scope of existing lists.
- Allow tailnet peers to query the router's current Tailscale IP on TCP/UDP port 53 when the native exit node is configured. Protected peers' earlier DNS redirects and Kill Switch rules still take priority.
- Normalize fresh os-tor 1.10 log levels to its accepted `notice` value before saving Tor settings. Its declared `notifications` default otherwise fails model validation on a new installation.
- Add Tor SOCKS access rules for `127.0.0.1/32` and `::1/128` when enabling the client. A newly installed os-tor plugin otherwise generates a deny-all SOCKS policy even after reaching 100% bootstrap.
- Give Tor a dedicated proxy tunnel slot so selecting a Tor route does not remove a saved proxy server. Keep the two short-lived proxy test slots separate.
- Expand saved proxy route capacity from eight to 16 while preserving existing slot assignments, Tor's dedicated slot, and the two ping test slots. Group Lists can now hold additional Mysterium nodes in failover order; only the selected group member needs to run.
- Allow Tor's dedicated slot in the OPNsense settings model. The old 0–7 model limit rejected a Tailscale device assignment before it could save.
- Resolve modern `.onion` names from assigned devices through Tor DNSPort and keep the resulting virtual addresses on the same Tor route. Ordinary Tor egress already worked, but the proxy DNS listener returned NXDOMAIN for onion names.
- Let TOR Login save a global exit country preference, with Automatic recommended. The selected country narrows exits for new circuits and is reapplied after Tor restarts; the connection check still reports the observed exit IP.
- Explain that iPhone Safari did not send `.onion` lookups to the router in the live test. Verify a Tailscale Tor route with a normal HTTPS IP check; a compatible browser must send onion requests through the assigned route, since a separate Tor connection does not test Blank VPN.
- Accept FreeBSD `pkg create`'s numeric archive owner placeholder only when payload entries still name `root:wheel`; this lets the native build verify without relaxing file content, mode, or manifest checks.

## 0.8.95

- Combine Tailscale connection status, dashboard addresses, settings link, and the collapsed setup guide in one Tailscale Network panel. Show the address only in the dashboard link and remove repeated explanatory copy.

## 0.8.94

- Show the VPN provider in parentheses throughout Group Lists, including server choices, the selected failover order, and saved group summaries. Proxy server labels stay unchanged.

## 0.8.93

- Group Lists now puts every saved VPN Login server under VPN Servers, including Proton tunnels and proxy-backed Mysterium or Nord locations. Proxy Login servers stay under Proxy Servers.
- Start Local Network at Local routing and remove the redundant routing-coverage heading and local dashboard address. Put Tailscale Network, its connection details and dashboard addresses above Tailscale routing, devices and rules.
- Remove the unsupported NymVPN and Orchid compatibility notice from the VPN Login interface.

## 0.8.92

- Reorder the dashboard pages to VPN Login, Proxy Login, Group Lists, Multi-Path Settings, Local Network, Tailscale Network, and System Settings.
- Give Local Network only its LAN/VLAN controls, local device IPs, and home dashboard address. Put Tailscale routing, peer IPs, connection details, and Tailscale dashboard addresses together on Tailscale Network. Keep the local and Tailscale Save, enable, and Kill Switch state separate.
- Collapse the Tailscale setup guide behind an underlined “click to view” control. Update the installation and routing instructions to use the new page names.

## 0.8.91

- Put the NymVPN and Orchid compatibility details on the VPN Login page. Explain why their decentralized networks cannot currently be signed into or imported as static WireGuard files on OPNsense, with links to each provider's documentation.

## 0.8.90

- Clarify that URnetwork website sign-in does not sign the router into URnetwork. Show how to use a hosted HTTPS proxy on any plan, a SOCKS5 proxy on UR Pro, or a UR Pro WireGuard profile through the existing manual import controls. No native UR Connect session is claimed.
- Document the current integration limits for URnetwork, NymVPN, and Orchid, including why Orchid's WireGuard and OpenVPN imports are not Orchid-network profiles.

## 0.8.89

- Accept Mysterium VPN's Residential WireGuard template on OPNsense. Its live template supplied one IPv4 and one IPv6 tunnel address plus 175 IPv4 CIDRs that cover every address except six infrastructure hosts, and two IPv6 CIDRs that cover the full IPv6 space. The Mysterium adapter verifies full-tunnel coverage before converting the routes to OPNsense's managed WireGuard format. It still rejects partial routes. The user added a Residential tunnel on the router and its test passed.
- Keep generic WireGuard imports strict about matching the configured tunnel address families to full-tunnel AllowedIPs. Accept bare Mysterium tunnel addresses by adding host prefixes before import, and allow more time for Mysterium's connection API to answer.
- Allow multiple saved Mysterium locations. The first uses OPNsense WireGuard; additional locations use isolated Mihomo WireGuard sessions because the provider can assign duplicate tunnel addresses. Each server gets an independent key. Additional active sessions use the shared eight proxy slots and remain subject to Mysterium's account limit.
- Make Hosting and Residential server types explicit, remember the last selected type, and load it on page open. Queue a type change behind an in-progress catalog request so the two requests do not collide on the router.
- Add a URnetwork setup guide in the VPN picker for importing a UR Pro hosted WireGuard profile. This is a hosted bridge; native UR Connect sign-in and sealed sessions are not available on OPNsense. Document why NymVPN currently has no compatible OPNsense router profile or sign-in.

## 0.8.88

- Add an explicit Mysterium sign-in walkthrough inside the VPN Login page. It separates website login from the five-minute router approval, explains how to open the approval link in the signed-in browser, names Mysterium's “Mysterium VPN Linux CLI” consent screen and its Allow step, and shows how to confirm the saved router login. The README follows the same steps.
- Accept Mysterium's larger Residential location catalog while keeping saved router state capped at 1 MiB. The live catalog was 1,290,910 bytes, above the previous 1 MiB HTTP response limit; curl reported an aborted write, which the dashboard incorrectly described as a WAN, DNS or clock failure. Oversized responses now get a size-specific error. The account login survived a dashboard reload, and Hosting returned 203 locations. No tunnel was created because the account had no active subscription.

## 0.8.87

- Use Mysterium's official approval page for browser sign-in. The alternate host showed the login form but returned HTTP 400 when submitting an email, so the dashboard now directs users to open the official approval link in another browser when needed. Email magic links must be completed on the same device.

## 0.8.86

- Add Mysterium VPN's alternate browser approval page when the primary page stays blank. The alternate link preserves the same five-minute router request, and Blank VPN continues checking for approval automatically.

## 0.8.85

- Check Mysterium VPN browser approval automatically while the link is pending and immediately when the user returns to the Blank VPN tab. Recover the saved login if the approval response is lost, and show when the five-minute link expires.

## 0.8.84

- Add a short post-install checklist for Local, OpenVPN, and Tailscale routing. The in-app Tailscale Guide now lists every nondefault exit-node, DNS, and peer-routing setting needed for protected clients.
- Record the post-restart DNS leak retest and the saved OPNsense Tailscale DNS setting.

## 0.8.83

- Explain the DNS setting required for protected Tailscale exit-node clients. The Tailscale guide now calls out the tailnet-wide override and the router-side DNS preference. Document the live DNS leak and its verified repair on the test iPhone.

## 0.8.82

- Make Tailscale Guide read-only: show the connection guide and direct OPNsense WebGUI addresses without a save form or separate gateway controls. Tailscale routing policies remain under Network Settings.
- Remove the unused dashboard alias from current package settings, API, resolver behavior, and documentation. The resolver uses a private reserved probe name; dashboard access remains through the OPNsense WebGUI.

## 0.8.81

- Remove the unpublished home-name link and setting. Show only the LAN, Tailscale, and available MagicDNS addresses that reach the OPNsense WebGUI.
- Put the install command before screenshots, shorten the first-install steps, and document the current DNS, Kill Switch, WebRTC, and MAC-reservation audit evidence and remaining 1.0 release checks.

## 0.8.80

- Load the proxy core class in the package update command so Check for update can reach the signed Blank VPN repository and report the installed version, available update, or up-to-date result.
- Make Proton's router configuration upload control visibly underlined. Test two proxies at once in Ping All even when a proxy already has a saved route, while keeping each test isolated from the active route.
- Show the Blank VPN dashboard's home and Tailscale WebGUI addresses together with the Tailscale MagicDNS link when available. Explain that both use OPNsense login and that a custom home name needs DNS.

## 0.8.79

- Remember the last selected VPN service in the browser and reopen it after a dashboard reload. Remove the initial “Loading saved settings…” splash while retaining an error and Retry control when settings cannot be fetched.
- Require a new Proton WireGuard configuration to change servers. Imports and replacements use the server and peer key in the downloaded file; the API rejects endpoint overrides. Keep restoration available for tunnels switched by older builds. The saved tunnel and routing assignments survive a configuration replacement.

## 0.8.78

- Report passed, failed, and unverified counts after VPN and proxy bulk pings, including a stopped run, so a completed test cannot hide failures behind its progress count.
- Explain TLS handshake and early HTTPS response failures in proxy test results. Live testing after 0.8.77 showed four of fourteen saved proxies passing; the remaining failures occurred at their upstream connections or HTTPS handshakes and stay visible per server.

## 0.8.77

- Put Proton sign-in, router configuration upload, replacement, and manual removal ahead of server switching. Explain Free and paid account use, private WireGuard keys, and the separate website session. Keep OpenVPN gateways available through OPNsense's native tunnel attachment.
- Fix approved proxy core status and update checks on standard OPNsense WebGUI installations where PHP does not provide the optional POSIX extension. Show installed core versions and an explicit update result, or retain the versions with a clear error.
- Allow more time for a newly started proxy test listener to complete upstream TLS, while preserving failed results and their connection details when the proxy remains unreachable.

## 0.8.76

- Keep an existing saved Mullvad login when signing in without selecting Save login. Only the explicit sign-out action forgets that login. Continue restoring saved logins after WebGUI sessions expire.
- Proton WireGuard tunnel credentials remain saved until the tunnel is explicitly removed or its credentials are replaced; temporary account or server failures do not remove them. Explain that Proton's website session is separate and a revoked configuration must be replaced from Proton's account portal.

## 0.8.75

- Keep saved dashboard settings available when a permission check or optional proxy catalog fails, and start Proton server loading only after the saved settings are ready.
- Restore the minute-by-minute maintenance task by importing its route-group class.
- Provide Proton account sign-in through Proton’s website, then import a WireGuard configuration and choose Free or Plus gateways in Blank VPN. Keep saved tunnel credentials when the account or server becomes unavailable; only explicit removal or replacement changes them.

## 0.8.74

- Fix a dashboard error that prevented saved VPN profiles, device rules, Multi-Path settings and the package updater from appearing.
- Keep package updates accessible to authorized users when dashboard data cannot load. Protect routing settings from edits until they load successfully.

## 0.8.73

- Open Proton’s official sign-in from VPN Login and import a WireGuard configuration for the first tunnel, or use an existing Proton profile. Choose Free or Plus gateways by country, city, and server without downloading a file for each location.
- Change the Proton account on a saved tunnel by replacing its WireGuard credentials. Use the gateway from the new configuration or the one selected in the menu. Assigned devices and services follow the updated tunnel.
- Import a separate configuration for each simultaneous tunnel and assign the tunnels independently. Resolve IPv4 address conflicts using Proton’s addressing and DNS scheme, and offer IPv4-only import for an IPv6 address conflict.
- Check the selected gateway against its Proton hostname. Restore the originally imported gateway even when the server directory is unavailable.

## 0.8.72

- Show each installed core version, the approved or OPNsense package version, and the number of saved proxy servers using that core.
- Keep single-core check, install, and rollback available in standalone Blank releases; show package versions and direct package-managed builds to OPNsense Firmware.
- Disable the Blank Networks package updater in OPNsense package-managed mode so plugin updates remain under Firmware.
- Stage OPNsense plugin hooks without replacing generated hooks and exclude Python bytecode from the staged source.
- Update About and pinned SSH install instructions.

## 0.8.71

- Run Proxy Ping All and Ping & Sort with two bounded concurrent checks while retaining full proxy-core HTTPS validation.
- Give each temporary proxy test its own locked listener slot and allow concurrent read-only tests while configuration changes remain exclusive.
- Keep active proxy exits serialized and preserve Ping All ordering and Ping & Sort latency ordering.
- Update About and pinned SSH install instructions.

## 0.8.70

- Route AnyTLS+REALITY share links to sing-box, which supports the combination through its shared TLS/REALITY client; keep ordinary AnyTLS on Mihomo.
- Validate AnyTLS+REALITY inputs for required SNI, public key, and direct TCP transport.
- Update About and pinned SSH install instructions.

## 0.8.69

- Serve approved Mihomo, tun2socks, Xray, and sing-box core archives from Blank Networks versioned GitHub releases on amd64 and aarch64.
- Add an automated mirror workflow that verifies pinned upstream checksums and FreeBSD architecture before hosting core archives.
- Migrate cached upstream core catalogs to the Blank-hosted catalog on upgrade.
- Keep core downloads pinned to the Blank-hosted catalogs and update About and SSH install instructions.

## 0.8.68

- Add explicit BSD 2-Clause licensing for Blank-maintained source and include the license in the package.
- Declare Blank VPN and bundled core licenses in both package manifests, following FreeBSD pkg metadata conventions.
- Include the project URL and license attribution in the package description.
- Update About and pinned SSH installer instructions.

## 0.8.67

- Normalize the product name in both the package update status and the completion notification so the ampersand displays correctly.
- Update About and pinned SSH installer instructions.

## 0.8.66

- Run safe VPN bulk pings with a bounded four-request pool and a read-only probe endpoint; unavailable probe paths are reported as unverified without changing firewall state.
- Race independent HTTPS checks through one proxy test listener and bound manual test timeouts while keeping proxy core tests serialized.
- Update About and pinned SSH installer instructions.

## 0.8.65

- Host normalized China Rules snapshots in the Blank repository. A weekly GitHub workflow pulls upstream data, validates and publishes the snapshot; routers update from Blank's repository and show the last update and next scheduled pull.
- Record upstream sources, checksums, attribution and license texts with the hosted snapshot. Passwall remains a coverage inspiration; it is not an update source.
- Update About and pinned SSH installer instructions.

## 0.8.64

- Rename the built-in Multi-Path item to **China Rules**.
- Confirm successful downloads with **China Rules applied** and add a Details disclosure explaining sources, rule types, and Shadow matching.
- Replace the unclear Advanced matcher labels with **Route host patterns** and **Stop routing host patterns**.
- Update About and pinned SSH installer instructions.

## 0.8.63

- Send the China rule download and refresh operation as POST so Get Rules can initialize or update the built-in China list.
- Rename the Groups page to Group Lists.
- Update the About version and pinned SSH installer instructions.

## 0.8.62

- Keep provider DNS available for device and Whole-Network routes selected through a saved server group by verifying the active group member's installed tunnel rule.
- Allow Local and Tailscale Whole-Network and per-device routing to save **No VPN or Proxy** so those clients use the regular ISP path.
- Update the About version and pinned SSH installer instructions.

## 0.8.61

- Display the Blank VPN & Proxy name correctly in System Settings update status, including status text containing an incorrectly escaped ampersand.
- Update About and pinned SSH installation instructions for this release.

## 0.8.60

- Add an optional advanced DNS matcher for exact-name, keyword and regular-expression China rules. It starts in shadow mode; enabling it routes matches through the selected VPN, proxy or explicit WAN bypass resolver and learns answers only into the matching PF destination table.
- Keep regular-expression matching semantics without widening exact or pattern rules into DNS suffix rules. Existing suffix, address/CIDR and custom Multi-Path behavior remains on the existing dnsmasq and PF paths.
- Require verified tunnel DNS routes and their PF block guards before using provider DNS endpoints; unmatched provider resolvers fail closed when those checks are not present.
- Use Blank VPN terminology in the interface and backend documentation. OpenWrt Passwall is referenced only as inspiration for the built-in China rule coverage.

## 0.8.59

- Extend Blank's built-in China list with `geosite:cn` domains and `geoip:cn` IPv4/IPv6 ranges from maintained geographic data files, alongside China domain and route feeds. The rule coverage is inspired by OpenWrt Passwall.
- Parse the GeoSite and GeoIP protobuf data with bounded input sizes and validate the CN dataset before atomic replacement. Keep the prior dataset when any source is invalid or too small.
- Treat the China IPv4 and IPv6 CIDR providers as alternatives, so a failed mirror does not block a valid update from the other provider.
- Convert GeoSite regex entries to DNS suffixes only when the regular expression has identical suffix semantics. Keep exact-name, plain, and other regex entries out of routing and report their counts instead of silently widening their match.
- Surface GeoSite/GeoIP counts and the number of exact or pattern rules whose matching semantics differ from Blank's DNS-suffix/PF model, so those differences are visible to operators.
- Update the About and pinned SSH install documentation for 0.8.59.

## 0.8.58

- Add a built-in, unassigned China Multi-Path list seeded on install and upgrade. Refresh its large rule set from China domain and route sources inspired by OpenWrt Passwall, without storing the feed contents in `config.xml`.
- Store validated, merged China domain, IPv4, and IPv6 feeds in a compressed private runtime cache. Failed or unexpectedly small downloads keep the last working rules; updates show per-family counts and source status.
- Group large domain sets into compact DNS rules and use content-addressed PF tables so a refresh applies the new set without expanding ordinary custom-list limits.
- Keep the China list in routing backups as a source marker and destination selection; the large downloaded data is refreshed from its upstream feeds on the target router.
- Add the China feed update guidance and installer version to the About and SSH install documentation.

- VPN Login has a VPN Service picker, an Add server action and a separate Saved VPN servers list. LAN and Tailscale assignments are managed in Network Settings.
- Adding another Mullvad server preserves existing tunnels and rules. Removed tunnels make their device keys available for reuse.
- Saved VPN servers show Standby, Ready, Error or Disabled. Error banners and failed tunnel test details can be dismissed.
- Mysterium VPN supports browser approval and location selection. IVPN supports account-ID sign-in and authenticator codes. Each allows one account-provisioned tunnel at a time.
- Additional NordVPN servers use isolated WireGuard sessions in the bundled Mihomo runtime.
- Browser, provider and routing fixtures exercise setup and state changes. Live paid-account sign-ins and simultaneous forwarding still require router testing.

## 0.8.15

- Per-device On Demand starts enabled for LAN and Tailscale routing rules. Kill Switch remains available per device.
- LAN devices can follow a unique DHCP reservation by MAC address. Blank VPN & Proxy clears affected firewall states after applying an address change.
- System Settings adds theme selection, signed in-dashboard updates, and same-router routing backup and restore.
- The signed Blank Networks repository provides amd64 and ARM64 updates through OPNsense Firmware on supported 26.7 systems.

## 0.8.16

- **Check for update** and **Update** are the two controls for signed package updates in Blank VPN & Proxy. The first successful check adds the package source to OPNsense Firmware.
- Use a base VPN for ordinary internet traffic with Multi-Path service overrides under Whole-Network coverage or in an individual LAN or Tailscale device rule. Combined routing keeps the Kill Switch on.
- The proxy list keeps pagination and removes the duplicate search and protocol filters.
- Device discovery gathers independent router diagnostics concurrently and reuses the DHCP reservation index. The dashboard avoids rebuilding device tables on unrelated edits.

## 0.8.17

- Device discovery uses active LAN DHCP leases alongside ARP. Blank VPN & Proxy shows eligible LAN devices outside the current coverage and displays discovered clients while viewing Whole-Network coverage.
- Multi-Path lists accept domain suffixes, individual IP addresses and CIDRs in the same editor or import file. Explicit IPv4 targets route without DNS learning. The editor shows the exact wildcard syntax.

## 0.8.18

- The dashboard, OPNsense menu, documentation, and release use the name **Blank VPN & Proxy**. The installed package ID remains `os-blank-vpn` for in-place updates.
- Saved LAN rules show **Offline** when the device is out of view and remain editable. MAC-following rules keep a visible IPv4 address while a current DHCP binding is unavailable.
- **Whole-Network + Multi-Path** has an adjustable Kill Switch. With it off, ordinary traffic uses the ISP WAN if the base server fails. Service assignments remain in force.
- **Bypass (direct internet)** uses the ISP WAN for matching domains and IP ranges, including under combined routing. Explicit **Blocked** mode keeps denying internet access.
- Added a YouTube preset for video, image, and API hostnames. A successful server test can clear earlier failed health checks so the route is available sooner.

## 0.8.19

- Whole-Network coverage allows device renaming and a **Bypass VPN** exception for eligible LAN devices. Independent device routing rules are kept for **Only devices I choose**.
- Multi-Path learns addresses through the selected service resolver and filters HTTPS and SVCB hints for routed domains. Ordinary traffic retains the base VPN and base DNS behavior.
- **Test route** checks the saved service’s DNS answer and its live PF table and tunnel rule. Combined coverage also verifies the client DNS redirect when applying rules.

## 0.8.20

- Saved VPN and proxy servers have a dedicated **Ping** column. Testing, reading errors, or clearing results leaves the server rows and actions in place.
- Multi-Path builds its server choices once and renders destination pickers when the tab is open.
- Dashboard refresh reuses a single proxy catalog read and shares WireGuard route lookups within each request.

## 0.8.21

- Whole-Network and device Kill Switches keep public client traffic off the ISP path. Bypass is paused in protected scopes, and a detected outage on any required base or Multi-Path exit closes the scope. Protected DNS uses the selected tunnel or local-only resolution.
- Enabling protection or detecting an outage invalidates affected PF sessions. Unconfirmed device bindings temporarily block public IPv4 on their LAN or VLAN. LAN device rules with a Kill Switch also block public IPv6 on that interface, including temporary addresses.
- Background proxy restarts use bounded retry delays. Healthy workers are kept running, unused tunnels are skipped by routine probes, and idle subscription checks avoid loading the catalog. Failed subscription refreshes retain the last good servers.
- Obsolete firewall table files are cleaned up, and the Mihomo on-disk proxy cache is disabled. Upgrading restarts assigned proxy workers once to apply the cache setting.

## 0.8.22

- Fixed a 0.8.21 regression that blocked Whole-Network + Multi-Path when an override lacked a successful health check. Ordinary traffic and DNS keep using a healthy base. Unavailable overrides block their own destinations. The Kill Switch still blocks direct ISP fallback and closes the protected scope when the base fails.
- A checked Multi-Path rule without a base routes working service lists independently and blocks unmatched destinations.
- An unavailable health probe preserves the last confirmed tunnel status. A verified failure still closes the affected path, and a successful probe reopens it.
- The Network dashboard shows the active Whole-Network route for its devices. Saved individual rules are used when individual coverage is selected.

## 0.8.23

- Saved VPN and proxy servers use compact, aligned rows. Status and ping results stay on one line, and desktop actions sit side by side. The lists switch to a two-column layout when the dashboard has less room.

## 0.8.24

- Network Settings offers independent Local and Tailscale coverage, each with Whole-Network and Only Devices I choose. Multi-Path lists can apply to Local, Tailscale, or both. Existing peer rules and shared lists keep their previous scope.
- Matching Multi-Path destinations use their selected exits ahead of the base VPN or proxy. With Kill Switch enabled, a base outage blocks unmatched traffic while healthy overrides keep working. An unavailable override blocks its own destinations.
- Base and override status are displayed separately. Multi-Path route tests open in a dialog and the list fits narrow screens.

## 0.8.25

- Tailscale exit-node forwarding applies source NAT on the selected VPN or WAN interface and tracks the return traffic to the original peer.
- Whole-Network, individual device and Multi-Path policies share that forwarding path. Unassigned peers in individual coverage can use the regular exit-node WAN path. Protected peers and destinations retain their Kill Switch guards.
- The device table reserves a Ping column. Test fills it with the measured router HTTPS latency, and clicking the value shows whether OPNsense observed a completed connection from the device.

## 0.8.26

- Keep VPNs selected by Tailscale device rules and combined policies ready, including existing rules saved with On Demand. Active Multi-Path exits stay ready alongside the base.
- Clamp TCP on Tailscale VPN paths to fit Tailscale’s MTU and retain DNS return states across interfaces. Route tests check for the installed source NAT and return rule.

## 0.8.27

- Active managed WireGuard exits recover from missing owned runtime interfaces, peers, or default AllowedIPs. Maintenance caps repair attempts and preserves the Kill Switch while checking the recovered path.
- VPN health checks use two independent HTTPS destinations through individually verified firewall routes. Proxy health checks verify the processes and loopback listeners for each assigned exit and retry failed runtimes with backoff.
- Device route tests distinguish recent replies from unanswered TCP attempts, even when a router-side HTTPS probe succeeds.

## 0.8.28

- A successful VPN test requires a bidirectional firewall state on the selected tunnel. The exact test flows are excluded from WAN source NAT so a router connection through the ISP cannot pass as a VPN test.
- Managed WireGuard tests report a missing handshake and the upgrade discards older unverified positive tunnel results. Protected routes retain their fail-closed behavior.
- Saved Mullvad exits support UDP 51820 and 53. Changing a port reuses the existing WireGuard key and keeps the saved routing assignments.
- FreeBSD CI exercises Whole-Network and per-device TCP through real WireGuard peers and checks that a failed tunnel probe cannot fall back to the WAN.

## 0.8.29

- Saved VPN and proxy servers have selection checkboxes, Select all, and Remove selected. Proxy selection covers every page. Removal validates the selection and protects servers referenced by routing settings or device rules.
- Saved VPN servers show Port between Status and Ping.
- Proxy columns are Name, Server, Protocol, Core, Ping, and Action. Edit changes the display name while keeping the original server details and connection settings. Custom names survive subscription refreshes.

## 0.8.30

- Preserve the WireGuard source address for provider DNS over UDP and TCP before outbound WAN NAT. Protected Mullvad DNS now follows the selected tunnel.
- Match the client DNS destination port in OPNsense redirect rules, so Whole-Network and device queries reach the selected VPN or proxy resolver instead of the Kill Switch DNS block.
- Reset existing LAN internet sessions when activating Whole-Network protection, including sessions already translated to a WAN or VPN address. Accept OPNsense's native PF state-kill response while keeping local and Tailscale states outside the reset.
- Reset a device's translated internet sessions when its own routing or Kill Switch policy changes, while retaining other devices and management sessions.

## 0.8.31

- Tailscale readiness checks the daemon's live no-SNAT preference. os-tailscale 1.4 can enable its kernel interface without setting this preference; Blank VPN now explains the missing step instead of reporting peer routing ready.
- Document the protected Tailscale exit-node setup and physical iPhone tests through both a Swiss proxy and Mullvad WireGuard, including the distinction between Tailscale's direct-WAN userspace path and Blank VPN's PF path.

## 0.8.32

- Tailscale base and per-device route tests now identify offline peers when no completed client connection is observed. The result tells the operator to reconnect the test device, select OPNsense as its exit node, and retry. A router HTTPS probe still remains separate from client forwarding evidence.
- Multi-Path route-test and route-detail popups use explicit Close buttons, so the WebGUI can dismiss them even if it intercepts form submissions.
- Record physical iPhone verification of Chicago Whole-Network + Multi-Path routing with YouTube through Stockholm, including the offline-peer incident and recovery. Both WireGuard exits used UDP 51820; the Tailscale management connection and kill switch remained active.

## 0.8.33

- Add a version-pinned SSH installer for first installs and upgrades. It checks OPNsense and the package ABI, verifies the release package checksum, saves a protected configuration backup, and installs the matching architecture.
- Add a one-command SSH path to each release page while retaining the explicit package download, checksum, and installation steps.

## 0.8.34

- Separate blue Save from green Enable VPN and red Disable VPN in both Local and Tailscale routing. Saving a disabled scope keeps it disabled.
- Add serial Ping & Sort for proxy servers, with a stop control and successful HTTPS latencies ordered lowest first.
- Show Multi-Path server ping results in each list row instead of a popup, and add a Download action for every saved list.
- Leave the TUN driver unloaded until a proxy tunnel starts. A fresh install with Tailscale present but no Blank VPN policy no longer triggers a routing sync.

## 0.8.35

- Make Mullvad, password/token, and IVPN sign-in buttons work even when the OPNsense page intercepts form submission. Enter still submits the active sign-in form.
- Recheck router sign-in state when a completed request loses its browser response, including Mysterium approval and the IVPN authenticator step, so a manual page refresh is unnecessary.
- Follow the router's available OPNsense locales for language metadata, translated sign-in labels, and locale-aware dates and server sorting. Missing plugin-specific translations fall back to English.

## 0.8.36

- Keep native Tailscale exit-node traffic on the local ISP WAN when Blank VPN's Tailscale scope is manually disabled, whether or not Local Blank VPN routing remains enabled.
- Install only the peer WAN pass, reply state, and source NAT for that disabled scope. A missing ISP WAN gateway still leaves internet unavailable.

## 0.8.37

- Fix a WebGUI dashboard error caused by calling OPNsense's console-dependent locale helper from PHP CGI. Offer all 20 OPNsense 26.7 locales without that call.
- Add Ping All and Ping & Sort to saved VPN and proxy lists. Explain why pre-add Mullvad ICMP and saved-tunnel HTTPS timings differ, and why proxy Ping does not verify client TUN forwarding.
- Add a latest-release SSH installer that verifies the selected release's published installer digest before running its checksum-checked package installer. Keep version-pinned and manual package commands in every release.
- Remind Mullvad users to review and delete unused tokens or device registrations while keeping active router devices.
- Confirm on a physical iPhone using OPNsense as a Tailscale exit node that disabling Blank VPN's Tailscale scope restores local ISP HTTPS and DNS. A fresh WebGUI reload no longer shows the locale error after the live hotfix.

## 0.8.38

- Add Edit → Restore device for saved Mullvad tunnels whose WireGuard keys were removed from the Mullvad account. It re-registers the existing public key, updates any newly assigned tunnel addresses in the owned OPNsense WireGuard configuration, and keeps the saved server ID, client rules, and Multi-Path assignments.
- Keep the warning precise: a Mullvad device used by a saved tunnel is still needed even when Blank VPN routing is disabled. One live account had four such missing registrations; the remaining New Jersey registration passed a protected HTTPS test while the others had stale handshakes.

## 0.8.39

- Show **Offline** for discovered LAN devices even before a routing rule is saved. Keep offline LAN and Tailscale rows visible and their existing actions available.
- Refresh device availability every 30 seconds while Devices and Routing has focus. Update only the availability labels and badges, so editing controls and drafts retain focus. A failed availability check shows **Unknown** instead of retaining an old Online result.

## 0.8.40

- Reconcile saved Mullvad WireGuard registrations with the account every ten minutes when a protected login is saved. If a registration disappears, restore its existing public key and update the owned native tunnel address, one server per maintenance run. This preserves server IDs and routing rules. A missing registration was confirmed on four live tunnels; the actor that removed them remains unknown.
- Bound recovery retries and keep a per-key cooldown. Never remove another account device to make a slot. Show a dashboard warning when recovery cannot finish because the saved account is unavailable, a slot is full, or configuration apply fails.
- Clear a stale failed Mullvad Ping result after a newer protected tunnel probe succeeds, while keeping fresh failures visible.

## 0.8.41

- Retry a missing Mullvad device registration sooner after an HTTP 400 response. During live recovery, Mullvad briefly rejected a missing key, then accepted the same saved public key on retry. Keep a five-minute per-key cooldown and a separate longer backoff for other failures.
- Show a specific retry warning for that response instead of suggesting the saved login or account slots are wrong. A subsequent healthy account check clears the warning.

## 0.8.42

- Reuse one registered Mullvad WireGuard device key and address across this router's saved relay profiles. Adding another server on the same account no longer consumes another device slot. An existing saved server with no registered key must be repaired or consolidated before adding more servers.
- Route each tunnel's protected HTTPS probes and provider DNS with its own source-port range. This keeps simultaneously active relays distinguishable to PF even when they share the router's device address.
- Stop automatic recovery from recreating deleted legacy per-server registrations when the account already has a registered router key. Preserve the existing per-key retry behavior if no router key remains.
- Verify simultaneous shared-key forwarding across separate WireGuard exits in FreeBSD 15.1 and protected probes across five live Mullvad relays with one account device slot in use. Existing installations with multiple registered keys require consolidation of their saved profiles before those extra account devices can be removed.
- Confirm a Tailscale iPhone browses through the shared-key Chicago exit, with bidirectional client PF states on the selected WireGuard interface, working protected DNS, and loaded kill-switch guards. The Tailscale management connection remains available.

## 0.8.43

- Retry post-install routing reconciliation up to two times after the OPNsense backend restarts. On the live 0.8.42 upgrade, the first reconciliation returned a generic maintenance warning and the immediate manual retry succeeded while all five tunnels and client routing remained healthy.
- Confirm the migrated router's automatic Mullvad recovery reports healthy with only one registered account device and creates no additional keys.

## 0.8.44

- Rename the Proxy server-list column to **Name / Group**. Servers imported by a subscription show its saved group name above the server's display name; manually added servers continue to show their own name. Existing server identity, endpoint, subscription membership, and edit behavior remain unchanged.

## 0.8.45

- Show **No VPN or Proxy · local ISP** on unassigned Tailscale peers under **Only Devices I choose**, and explain this default beside the coverage selector. Removing a peer rule now explains its ISP fallback.
- Confirm on the live router that pausing an iPhone's Full rule sends fresh IPv4 traffic through WAN source NAT and returns the ISP address, while both a numeric-IP site and `example.com` load. Restore the Full rule after the test. No forwarding rule change was needed for this path.
- Exercise Full, Multi-Path, and unassigned Tailscale peers together in the isolated FreeBSD PF regression test. Run that test on every repository push alongside the WireGuard forwarding tests.
- Document Tailscale SSH check mode and its periodic reapproval under the SSH install instructions.

## 0.8.46

- Import decoded `ssr://host:port:protocol:cipher:obfs:password` links as well as base64-encoded SSR links. Keep an existing server's identity when the format changes, and use a link fragment as its display name when no SSR remarks field exists.
- Validate legacy Shadowsocks CFB and RC4 import fixtures with the bundled Mihomo core, plus VLESS XHTTP REALITY with the bundled Xray core. These configuration checks do not imply a particular remote endpoint is reachable or accepts the supplied account.
- Keep TLS certificate checks enabled. Live diagnostics confirmed the router's saved Shadowsocks and Trojan servers work; three saved VLESS REALITY profiles timed out through both Mihomo and Xray, while another REALITY profile worked through both. No client routing or Tailscale management setting was changed.

## 0.8.47

- Load installed core versions when the Proxies page opens, then refresh them when Core updates and storage opens. Show a loading or readable error row instead of an empty table, and add **Reload status** for a direct retry.
- Make installed core versions prominent and keep all four rows visible after **Check for updates**. Report the actual version of an installed system sing-box executable when the bundled one is absent.
- Cover the full four-core table, failed status response, retry, and update check in the browser fixture at desktop and mobile widths.
- Keep the core archive picker inside the Core panel on narrow screens; opening the panel no longer adds page overflow.

## 0.8.56

- Resolve proxy endpoint hostnames with encrypted bootstrap DNS in Mihomo, Xray, and sing-box instead of the router's ordinary system resolver. Keep proxy client DNS on the selected upstream and stop returning unsupported IPv6 answers from the proxy DNS listener.
- Block a known routed device IPv6 address from using ISP egress even when its IPv4 failure action is set to WAN.
- Add regression checks for encrypted proxy DNS configuration, single-device IPv6 fail-open, and document the tested privacy properties and limits for encrypted DNS, WebRTC, IPv6, and peer-to-peer traffic.

## 0.8.57

- In Multi-Path, show Service, Server, Routing, Ping, and Actions as separate columns. Give the Server selector a narrower maximum width and keep row actions wrapped within their column.
- When Ping is pressed for a server group, test the first server in its saved order and display that server's result in the Ping column.

## 0.8.55

- Fix group discovery after dashboard refresh. OPNsense model fields support property access but report `false` from `isset`; reading groups must iterate the model field directly.
- Add a regression test for OPNsense magic-property behavior so saved groups remain visible in Groups, Multi-Path, Whole-Network, and device routing choices after refresh.

## 0.8.54

- Keep the saved group name, members, and ID selected after **Save Group** so the just-saved list remains visible and another save updates it instead of creating a duplicate.
- When removing the group currently open in the editor, clear only that group draft and confirm that its saved VPN and proxy servers remain.
- Cover retained editor state, repeat-save idempotency, routing visibility, login-list separation, and server-preserving group removal in the browser fixture.

## 0.8.53

- Show a live Save Group result and reflect a successful save immediately in the saved group list and every routing server picker, even if a later dashboard refresh fails.
- Keep groups out of VPN Login and Proxy Login. Removing a group deletes only that named selection; its VPN and proxy member servers remain saved.
- Cover saved-list visibility, routing choices, login-list separation, and group-only removal in the browser fixture.

## 0.8.52

- Fix Mullvad tunnel creation when reusing the router's single device key across servers. Check the relay's public endpoint against the active WAN route, and do not mistake the already-local inner tunnel address for a remote WAN destination.
- Add a regression fixture for a WAN-routed relay endpoint alongside a reused WireGuard address that correctly routes to `lo0`.

## 0.8.51

- Make Mullvad **Add server** show its pending, successful, and failed state next to the button. Keep the button disabled during router operations so repeated clicks cannot be silently ignored.
- Show actionable inline guidance when the Mullvad session or server selection is unavailable, and retain the router error when registration fails.
- Cover rejected and successful Mullvad server additions in the responsive browser fixture.

## 0.8.50

- Load the saved VPN and proxy catalog when opening Groups and display a clear loading/error status instead of leaving the server pickers empty. Cover selecting, ordering, and saving VPN and proxy members in the browser fixture.
- Keep a group's current healthy member selected across service refreshes and firewall reloads. Advance to the next configured member only after the active member fails its health check.
- When every member fails, preserve Kill Switch behavior and continue probing one group member at a time. A successful probe resumes routing through the recovered member, which remains selected until it fails.
- Cover sticky selection, ordered advancement, full outage, and recovery behavior in routing regression fixtures.

## 0.8.49

- Add named routing groups with ordered VPN and proxy server members. Users can create and edit groups from the new Groups tab and select groups anywhere a routing destination is chosen.
- Add a backup server to Local and Tailscale Whole-Network coverage. Health checks move traffic to the next healthy group member or backup; when all configured choices fail, the existing Kill Switch policy decides whether traffic is blocked.
- Probe a rotating group member while every member is down, allowing recovered servers to be discovered without keeping every standby proxy runtime active.
- Persist groups and Whole-Network backups in routing backups, including compatibility with older backup files. Cover group failover, backup failover, Kill Switch, recovery probing, API validation, and the responsive Groups UI.

## 0.8.48

- Give Local and Tailscale **Devices and Routing Rules** tables the same Device, Address, Availability, Server, Routing, and Ping columns. Keep the interface name beneath a LAN address and update Availability during device presence polls.
- Add an inline Server dropdown with blue **Save**, **Cancel**, and **Edit** for each manageable device. A server change remains a draft until Save; Cancel restores the saved server. Replace **Select** with **Edit** for unassigned devices.
- Save a new individual Full rule or change an existing Full rule directly from the row. Preserve an existing Base VPN + Multi-Path mode, Kill Switch, backup, On Demand, and MAC binding when changing its base server. Apply saved changes through the existing validated assignment API and switch current sessions when possible. Whole-Network, Multi-Path-only, blocked, and paused rules continue to use Edit or their enable control for policy changes.
- Cover local and Tailscale inline saving, cancellation, refresh preservation, new-device assignment, availability, and responsive table layout in the browser fixture.
