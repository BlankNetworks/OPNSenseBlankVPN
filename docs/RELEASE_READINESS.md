# Release readiness audit — 2026-11-28

This audit covers the 0.8.81 package on one amd64 OPNsense 26.7 router, the repository source, and the [release checks](https://github.com/BlankNetworks/OPNSenseBlankVPN/actions/runs/46173688957). It does not certify every client, provider, router, or proxy server. The router's WebGUI shows only the LAN, Tailscale, and MagicDNS links; the unpublished home-name link is gone.

| Area | Evidence | Result |
| --- | --- | --- |
| Package and updates | `pkg check -s os-blank-vpn` passed on the router. The installed CLI checked the signed repository and the WebGUI showed installed 0.8.81, up to date. Both architecture packages passed their FreeBSD package checks. | Passed for this installation. |
| Protected DNS | The router had 12 Blank VPN DNS redirects, a protected loopback DNS listener answered `example.com`, and the selected resolver configuration has no general WAN upstream. PHP fixtures check DNS plans and guards. | Configuration and one router lookup passed. A fresh DNS leak check from each routed client and policy is still needed. |
| Kill Switch | The router had Blank VPN firewall block rules and guards. The isolated FreeBSD forwarding job passed the kill-switch tests, including tunnel loss and IPv6 blocking. | Automated checks passed. A current physical client outage test and WAN capture are still needed. |
| WebRTC | Blank VPN routes matching packets; it does not control ICE candidate exposure in a client's browser. [WebRTC ICE candidates can expose interface addresses](https://developer.mozilla.org/en-US/docs/Web/API/RTCIceCandidate/address). | Requires testing each browser and device while assigned to a tunnel. No universal WebRTC leak claim is supported. |
| Follow DHCP reservation by MAC | `DeviceIdentity` resolves the current unique reservation on the assigned LAN/VLAN, rejects conflicting lease claims, and never falls back to the saved old IP. The PHP fixture covers reservation movement and conflicts. | Code checks passed. A physical lease change and old-IP reassignment test remain. PF matches IP; a DHCP reservation is not MAC authentication and cannot prevent spoofing. |
| Public release coverage | The [validation plan](../VALIDATION.md) still lists plain OPNsense first install, current physical DNS and outage tests, ARM64 routing, and a 72-hour soak. | 1.0 gate remains open. |

## Next checks for 1.0

1. On a routed LAN client and a routed Tailscale client, record IPv4 and IPv6 public addresses, UDP and TCP DNS resolvers, browser WebRTC ICE candidates, and WAN packet capture. Repeat with a VPN and a proxy, and compare with an intentionally unassigned client.
2. Stop each selected exit under a timed rollback. Confirm no protected client WAN or public IPv6 egress, then restore the exit and confirm recovery. Test backup and explicit WAN fallback separately.
3. Move one device's DHCP reservation to a new IPv4 address, renew its lease, then assign the old address to another device. Confirm only the original MAC's current reservation follows the tunnel and a conflict fails closed.
4. Perform a fresh install on plain CE 26.7, run the same routing checks on supported ARM64 hardware, and complete the sustained operation checks in [VALIDATION.md](../VALIDATION.md).
