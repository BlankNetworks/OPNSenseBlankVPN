# Routing privacy and verification limits

Blank VPN & Proxy controls traffic that reaches the OPNsense router and matches an enabled routing policy. It cannot make an unconditional anonymity, DNS-leak, WebRTC, or torrenting guarantee for every device and configuration.

## What protected routing enforces

- Whole-Network Full routing and a Full device rule route IPv4 through the selected VPN or proxy. With Kill Switch enabled, traffic outside connected/local networks is blocked if the selected path is unavailable.
- Client UDP and TCP DNS on port 53 is redirected to the policy's local DNS listener. The listener uses the selected exit's resolver when its route and firewall guard are verified. Protected listeners have no general WAN resolver.
- Client IPv6 egress is not carried through the current Blank VPN & Proxy tunnel interfaces. Whole-Network protection blocks internet-bound IPv6. Device Kill Switch protection blocks upstream IPv6 across the managed LAN or VLAN, including temporary IPv6 addresses. A known IPv6 address on a routed device is now blocked even when its IPv4 failure policy is set to WAN.
- Proxy endpoint hostnames are bootstrap-resolved by the proxy core. Mihomo now uses DNS over TLS to IP-literal resolvers, Xray uses local-mode DNS over HTTPS to IP-literal resolvers, and sing-box uses certificate-validated DNS over TLS. Client domain DNS remains configured through the selected proxy.
- PF guards reject protected traffic that cannot use its selected tunnel. A successful local SOCKS test alone does not verify client traffic through the proxy TUN interface.
- For Full and Full + Multi-Path routing, common STUN/TURN ports (3478, 5349, and 19302–19309) take the selected base exit before a destination Bypass rule. They are blocked when that exit is unavailable. Public IPv6 on these ports is blocked because the current exits are IPv4-only. An explicit per-device Local ISP rule remains direct.

These controls apply only when clients use OPNsense as their gateway and the matching policy is enabled. An unassigned device under **Only devices I choose**, **Off**, **Bypass**, and a selected WAN-fallback policy intentionally allow local ISP traffic. Those modes cannot support a no-ISP-egress claim.

**Follow DHCP reservation by MAC** tracks a device's current reserved IPv4 address on its assigned LAN or VLAN. Firewall rules still match IP addresses. A DHCP reservation does not authenticate the client or prevent MAC spoofing; use Whole-Network coverage when protection must not depend on one client's current address.

## DNS behavior and limits

Port 53 DNS redirection does not identify DNS carried inside HTTPS or TLS. Under Full routing, such encrypted DNS is ordinary client traffic and follows the selected tunnel. Under Multi-Path, the router cannot learn domain-to-address mappings from encrypted DNS, so the connection stays on the applicable base route or policy default. With an ISP fallback, bypass, or no route, the ISP path can carry that encrypted DNS connection.

The router must contact VPN or proxy endpoints over its WAN to establish the tunnel. Proxy endpoint DNS bootstrap is encrypted, but the DNS provider still sees the router's public source address and the proxy endpoint name. Tunnel endpoints and traffic volumes remain visible as network metadata to the ISP.

Do not interpret a passing DNS test as proof that every client app uses the router resolver. Tests should include the actual client, policy, address family, and applications in use.

## Proton VPN server directory

**Sign in to Proton** opens the official Proton account portal. Enter your Proton account password and complete any two-factor challenge there. Blank VPN & Proxy receives only the WireGuard file that you explicitly import through the HTTPS WebGUI. Replacing credentials applies the new file’s identity and your chosen gateway to the selected tunnel and its assigned traffic. The Free and Plus directory filters operate locally on the catalog and do not query the account’s plan or active session count.

When you browse Proton VPN gateways, the router requests Gluetun’s public Proton server catalog over HTTPS from GitHub. GitHub receives the request’s source IP. The request contains no Proton account credentials, WireGuard keys, or routing assignments. On selection, the router resolves the listed Proton hostname and checks the resulting address against the catalog before setting the WireGuard peer. The private key stays in the router’s WireGuard configuration. Restoring the imported gateway uses the peer saved on the router. [Gluetun Proton catalog](https://github.com/qdm12/gluetun-servers/blob/main/pkg/servers/protonvpn.json)

## IPv6, WebRTC, and peer-to-peer traffic

Tor client routing uses the OPNsense Tor SOCKS listener through a managed proxy tunnel. Tor carries TCP streams. UDP, including QUIC and many real-time or P2P protocols, cannot use a Tor route. A Tor base or device selection requires a Kill Switch, and a Multi-Path destination selected for Tor is guarded against WAN fallback when the Tor exit is unavailable. The router-side **Check Connection** confirms a Tor exit for one HTTPS request; it does not prove every client application follows that route. Check the assigned client’s public IP, DNS, and WebRTC behavior separately. OPNsense Tor exit hosting is independent of client routing. Hosting exposes the chosen relay port on OPNsense WAN and associates outbound relay traffic with the public IP; an upstream modem forward and outside reachability test remain the operator’s responsibility. [OPNsense Tor plugin](https://docs.opnsense.org/manual/how-tos/tor.html) · [Tor relay requirements](https://community.torproject.org/relay/relays-requirements/)

Current Blank VPN & Proxy client tunnels route IPv4. IPv6 internet traffic is blocked for protected Whole-Network coverage and for a LAN/VLAN with a device Kill Switch. Devices using unprotected, bypass, or fail-open policies can use ISP IPv6; address discovery and temporary IPv6 behavior also depend on the OPNsense interface and client configuration.

WebRTC ICE can disclose local or private interface addresses to a web application or peer independently of the public egress IP. The router does not install browser-specific WebRTC policy. The common STUN/TURN port rules above cover only those ports; custom servers using other ports or web transports may follow an explicit Bypass destination. Verify WebRTC behavior in the actual browser and device. In a December 2026 iPhone test, a broad Google Bypass sent Google STUN on UDP 19302 directly to the ISP while the page used a Trinidad tunnel. After the update, the user reported no WebRTC leak or local IP, and the router's hour-long state sampling found no unintended direct WAN state. These results apply to the tested client and configuration.

The firewall routes ordinary TCP and UDP packets and does not identify torrent protocols. UDP capability varies by proxy protocol, upstream server, and provider; some providers also restrict peer-to-peer traffic or incoming connections. Repository tests cover configuration validation, protected DNS, IPv4/IPv6 firewall guards, and isolated VPN forwarding. They do not certify named torrent clients, every tracker/DHT/uTP flow, every proxy server's UDP support, or provider terms. Bind a P2P client to its intended tunnel when supported and test the exact client and provider before making any P2P safety claim.

## Verification performed by the repository

Automated checks validate generated proxy-core configurations, routing/DNS plans, PF rule ordering, IPv6 guards, tunnel health checks, and isolated FreeBSD forwarding. These checks are not a substitute for testing each supported OPNsense version, WAN, client, app, VPN provider, proxy endpoint, and DNS mode on the target network.
