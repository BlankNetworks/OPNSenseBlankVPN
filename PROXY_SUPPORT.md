# Blank VPN & Proxy proxy support

Blank VPN & Proxy imports individual upstreams and can enable up to eight proxy exits. Each enabled node gets a FreeBSD tunnel, private loopback SOCKS and DNS listeners, and a distinct exit in Multi-Path and device policies. The router's existing local and default routing remain the base. Enabled proxy exits are scoped to matched IPv4 traffic. UDP forwarding depends on upstream protocol and transport. IPv6 follows the existing Blank VPN & Proxy policy, including its strict-interface and learned-destination guards.

## Cores and formats

| Core | Accepted inputs and coverage |
| --- | --- |
| Mihomo 1.19.34 | HTTP, HTTPS, SOCKS5, Shadowsocks including supported stream and AEAD ciphers and SS2022, SSR, VMess, VLESS, Trojan, Hysteria 1 and 2, TUIC, AnyTLS and Snell. Structured Clash nodes also cover the supported WireGuard, SSH, Mieru, MASQUE, Sudoku, ShadowQUIC, GOST relay and TrustTunnel adapters. The core validates each cipher and transport. Mihomo does not support AnyTLS+REALITY, so Blank automatically routes that share-link combination through sing-box. |
| Xray 26.11.9 | VLESS links using XHTTP, KCP or VLESS Encryption, and individual native HTTP, SOCKS, Shadowsocks, VMess, VLESS, Trojan and Hysteria outbounds. Native structured outbounds can specify compatible transports including REALITY, Vision, XHTTP and supported FinalMask fields. |
| sing-box 1.14.4 | Individual native outbounds for HTTP, SOCKS, Shadowsocks, VMess, VLESS, Trojan, Hysteria 1 and 2, TUIC, AnyTLS (including REALITY), SSH, Naive and ShadowTLS. The bundled FreeBSD build includes QUIC, WireGuard, uTLS, gVisor, and gRPC. Naive requires a sing-box build with Naive outbound support. AnyTLS+REALITY share links require `security=reality`, `pbk`, and `sni`. |
| tun2socks 2.7.0 | FreeBSD IPv4 TUN bridge. Blank VPN & Proxy programs the gateway rules and runs the proxy engines on loopback. |

The import panel accepts newline-separated links, base64 URI lists, Clash YAML or JSON proxy entries, and native JSON outbound objects or arrays. Shadowsocks links accept both encoded and plain-text credentials, and SSR links accept both base64-encoded and decoded server records. A provider configuration can include other application settings. The importer extracts individual proxy nodes from the document. TLS certificate verification remains enabled, and file-based credentials, privileged routing settings, and arbitrary chaining are excluded. An explicit plain HTTP or SOCKS endpoint can be used on a trusted network. Imported legacy options are shown in the catalog and remain inactive until an exit is enabled.

SOCKS5 links accept `socks5://` and `socks5h://`, with optional URL-encoded credentials. Add `tls=true`, `sni=example.com`, or `udp=true` as query options when the provider offers them. Manual SOCKS5 entries accept the same options in **Advanced link parameters**. The server must support UDP ASSOCIATE to carry UDP. [Mihomo SOCKS documentation](https://wiki.metacubex.one/en/config/proxies/socks/)

For paired plugins or custom protocol settings, use a compatible structured node. A format may parse successfully while a particular core build rejects its cipher, credentials, or transport. A passing core configuration check only establishes that the installed engine accepts the settings; a passing server ping proves a fresh HTTPS request traversed that upstream. The AnyTLS+REALITY share-link conversion has not yet been validated against a live provider; verify an actual connection with a provider endpoint before relying on it. If REALITY endpoints fail, check the endpoint, account, public key, short ID, SNI, and transport with the provider before changing client routing.

## Source index coverage

The supplied source index was used to identify protocol families, official core schemas, and router integration boundaries. The sources include categories that serve different roles.

| Index sections | Relationship to this implementation |
| --- | --- |
| 01–11 and 29 | Runtime families and compatibility references. Mihomo covers Clash-compatible nodes and several legacy variants. Xray and sing-box have native adapters. Proprietary or vendor-specific nodes require a compatible upstream implementation. |
| 12–15, 19–20 and 28 | Linux router integrations, management panels, installer examples, and client UI references. Blank VPN & Proxy uses native OPNsense rule and process management. |
| 16–18 and 31 | Subscription parsing and provider format references. WannaFlix and SSRDOG are usable when the supplied feed returns a supported format. Subscription URLs and credentials stay on the router. |
| 21–23 | DNS learning, ordinary proxy protocols, and TUN forwarding. Multi-Path uses PF destination tables and the FreeBSD TUN bridge. |
| 24–27 and 30 | Separate tunnel products, Tor transports, research projects, and Ombra or Obscura references. These need their own verified FreeBSD adapter or a compatible standard proxy endpoint. |

Juicity, raw legacy V2Fly engine execution, separate Trojan forks, full provider-driven proxy groups, and product-specific protocols without a compatible adapter still need implementation. Linux eBPF paths, arbitrary router scripts, and server panel features are outside the client routing adapter.

## Operations

An HTTPS subscription fetch uses pinned public addresses and TLS verification. Each HTTPS redirect is checked before following it. Imported servers can be tested before activation. The test uses a loopback SOCKS listener and leaves device routing off. Refreshes retain the prior usable list on error and retain enabled node configurations when a provider removes or rotates them. Remove an old exit and enable the new node when you want to adopt changed credentials or transport settings.

Proxy transport settings and subscription URLs are saved in the private `/var/db/blank-vpn/proxy-catalog.json` file. Native OPNsense configuration stores the route reference. Back up both when migrating routers, and treat the private catalog as a credential file. The standalone release installs the pinned cores to `/usr/local/libexec/blankvpn`. The upstream plugin package mode uses optional OPNsense core packages from `/usr/local/bin`, and the dashboard reports versions and package-catalog availability. Core versions and updates in that mode are controlled by OPNsense Firmware; Blank's archive updater and rollback are disabled.

Proxy workers run as the dedicated `_blankvpn` account. Root creates and configures each FreeBSD TUN interface, grants that worker access only to its device, and keeps proxy configuration files root-owned and group-readable in `/var/run/blankvpn`. The worker has no write access to those configurations. Proxy core updates are stored under `/usr/local/libexec/blankvpn/updates` with execute access for that group.

Validate a new core in a lab before enabling a production exit. Check that the SOCKS and DNS listeners bind to loopback, that the selected upstream carries traffic, and that loss of the upstream or FreeBSD tunnel leaves protected routes blocked. Verify UDP and DNS independently for each protocol.

## Upstream documentation

- [Mihomo configuration](https://wiki.metacubex.one/en/config/) and [releases](https://github.com/MetaCubeX/mihomo/releases)
- [Xray transport documentation](https://xtls.github.io/en/config/transport.html) and [releases](https://github.com/XTLS/Xray-core/releases)
- [sing-box outbound documentation](https://sing-box.sagernet.org/configuration/outbound/) and [OPNsense sing-box port](https://github.com/opnsense/ports/tree/master/net/sing-box)
- [tun2socks](https://github.com/xjasonlyu/tun2socks)
- [Shadowsocks AEAD and SS2022 specifications](https://shadowsocks.org/) and [ShadowsocksR protocol documentation](https://github.com/shadowsocksrr/shadowsocks-rss)
