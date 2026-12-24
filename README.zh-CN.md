# Blank VPN & Proxy

Blank VPN & Proxy 是 OPNsense 插件，可将指定设备或网站流量通过 WireGuard、OpenVPN、Tor 或代理服务器转发。管理页面使用现有的 OPNsense 账号登录；“Multi-Path Settings” 可以为不同目标选择不同出口。

**URnetwork：**在 **VPN Login → URnetwork** 保存 API 密钥，搜索城市或使用 Best Available，然后填写 **New connection name**。如果已有托管连接，可在 **Use connection** 中选择。免费账户可通过 **Add to Proxies → HTTPS → Save proxy** 添加一个 HTTPS 代理；托管 WireGuard VPN 与 SOCKS5 需要 UR Pro。免费账户只能有一个活动托管连接，包括在 UR.io 网站创建、但未导入 Blank VPN 的连接；要腾出名额，先在 UR.io 删除旧连接。保存多个真实托管节点需要相应套餐容量。免费版原生 App VPN 使用另一种协议。托管连接不提供原生 App 的端到端后量子加密。参见[官方托管代理说明](https://ur.io/docs/hosted-proxies)。

连接模式包括 Auto、Web、Streaming。托管连接使用中继路径，但不提供原生应用的端到端后量子加密。官方提供 Linux x86-64 和 ARM64 节点程序，ARM64 程序已在 iStoreOS 测试路由器上运行；OPNsense 使用 FreeBSD，目前没有经过验证的节点程序，因此不能通过本插件托管 URnetwork 节点。节点授权码与连接 API 密钥不同。

**Torrent Mode（种子模式）**目前仅支持 IPv4 种子流量。为本地或 Tailscale 设备选择“全部流量”和 VPN 或代理出口，再开启 Torrent Mode；公网 IPv6 会被阻止，未来更新计划支持 IPv6。此模式强制开启 Kill Switch，并忽略该设备的直连 Bypass 规则。使用前应在每台实际设备上验证 DNS、出口 IP 和隧道断开时的行为。

Multi-Path 顶部固定显示 **China Rules**、**Youtube + (TV & Music)**、**Apple** 和 **Google**。China 和 YouTube 使用经过校验的仓库快照；Apple 和 Google 随软件包提供。四个固定清单提供 **Test**、**Edit**、**Download** 和 **Details**，China 与 YouTube 另有 **Update**。YouTube 包含原有域名与用户提供的 34,257 个 IP 网段。地址可能共用或过期，请在客户端验证实际路由。

China Rules 和 YouTube 的仓库快照仍是基础清单；可通过 **Edit** 添加条目或排除下载清单中的准确条目。编辑会在 **Update**、重启和设置备份/恢复后保留。**Download** 导出实际生效的清单。每个固定清单最多添加 1,000 条、排除 1,000 条，每个输入栏最多 128 KiB。**Netflix 现为普通自定义清单**：升级时保留已有条目和出口，新安装不会自动创建。可直接编辑或删除，不再自动更新。

China Rules 已排除 `apple.com`、`aaplimg.com`、`apple-mapkit.com`、`cdn-apple.com`、`mzstatic.com` 等通用 Apple 域名，并保留中国专用的 `apple.cn`、`apple.com.cn` 和 `icloud.com.cn`。独立的 Apple 固定清单包含通用 Apple 域名、原有 Apple 目标和三个 IPv6 网段。升级时 Google 固定清单保留原有 Google Services 条目及出口；新安装的 Apple 和 Google 默认不指定出口。两者均可通过 **Edit** 增加或排除条目。点击 China Rules 的 **Update** 下载最新快照。

[可下载的自定义清单](data/streaming-lists/README.md)包含 British Streaming（BBC iPlayer、ITVX、Channel 4）、Netflix 和 USA Streaming（Hulu、Peacock、Paramount+、Max、Prime Video 及 Disney 账号端点）。导入为自定义 Multi-Path 清单后选择出口；这些文件不属于四个固定清单。

[简体中文](README.zh-CN.md) · [English](README.md) · [源代码与版本](https://github.com/BlankNetworks/OPNSenseBlankVPN/releases)

自定义列表预设仅有 **Hulu** 和 **WhatsApp**；WeChat 已由 China Rules 覆盖。WhatsApp 预设包含 `whatsapp.com`、`whatsapp.net` 和 `wa.me`，Blank VPN 会学习这些域名当前解析得到的 IP。WhatsApp 与其他 Meta 服务共用网段，因此不内置宽泛的静态 Meta IP 网段。使用其他域名或直接 IP 的通话及客户端可能需要补充规则，请在客户端核实实际路由。

若保存 Multi-Path 出口时提示规则重叠，请展开错误中的 **Details**，查看当前条目、冲突清单及其匹配条目。像 `.uk` 这样的宽泛后缀可能匹配其他清单中的网站；缩小条目范围后再保存。被拒绝的保存不会改变现有路由。

**检查服务路由：**保存的域名或 IP 对应的当前目标地址进入该服务的已学习或明确指定地址集合后，Multi-Path 才会按所选出口转发。域名学习要求客户端的 DNS 查询能到达路由器；客户端缓存或加密 DNS 可能使地址未被识别。若域名经过 CNAME 跳转，请检查最终主机名，必要时将该准确名称加入服务清单，并核对实际连接的路由。服务范围设为本地和 Tailscale 时，两种设备使用同一份清单。[英国电视实测记录](VALIDATION.md#british-tv-multi-path-live-routing-2026-12-07)展示了排查方法；流媒体服务是否接受某个出口仍需单独验证。

全流量和全流量加多路径模式会优先通过所选基础隧道路由常见 STUN/TURN 端口（3478、5349、19302–19309），即使 Google 等宽泛直连列表包含目标地址；隧道不可用时会阻断这些端口。浏览器仍可能通过其他端口或本地候选地址暴露信息，请在实际客户端复测 WebRTC。

## 通过 SSH 安装或升级

先在 OPNsense 的 **System → Configuration → Backups** 保存配置。将下方 `root@ROUTER` 换成路由器的 SSH 地址，然后在**自己的电脑**上运行：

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

此开发分支的安装程序会检查 OPNsense 版本和 CPU 架构，并使用固定的公钥验证 FreeBSD 软件包仓库签名及软件包摘要。发布此更新之前，0.8.187 仍采用旧的校验值安装流程。升级会保留现有的 Blank VPN 设置。安装后，在 OPNsense HTTPS 管理界面打开 **VPN → Blank VPN & Proxy → Dashboard**。新安装默认关闭流量路由和 Tor。

路由器启动后，Blank VPN 会先恢复已保存的代理出口，再逐个更新订阅。每个已保存的订阅在启动后更新一次；“每六小时自动更新”选项只控制之后的定期更新。如果订阅暂时无法下载，已分配的服务器仍可测试和使用。

### 直接下载安装包

在路由器上运行 `opnsense-version -a` 和 `pkg config ABI`，再选择**同一版本和架构**的文件。手动安装时还需下载对应的 SHA-256 文件，并按照[该版本的安装说明](https://github.com/BlankNetworks/OPNSenseBlankVPN/releases/tag/v0.8.178)验证文件。上面的 SSH 安装程序会自动完成选择和校验。

| OPNsense | x86-64 / amd64 | ARM64 / aarch64 |
| --- | --- | --- |
| 26.7 / FreeBSD 15 | [安装包](https://github.com/BlankNetworks/OPNSenseBlankVPN/releases/download/v0.8.178/os-blank-vpn-0.8.178-amd64.pkg) · [SHA-256](https://github.com/BlankNetworks/OPNSenseBlankVPN/releases/download/v0.8.178/os-blank-vpn-0.8.178-amd64.pkg.sha256) | [安装包](https://github.com/BlankNetworks/OPNSenseBlankVPN/releases/download/v0.8.178/os-blank-vpn-0.8.178-aarch64.pkg) · [SHA-256](https://github.com/BlankNetworks/OPNSenseBlankVPN/releases/download/v0.8.178/os-blank-vpn-0.8.178-aarch64.pkg.sha256) |
| 26.1 / FreeBSD 14 | [安装包](https://github.com/BlankNetworks/OPNSenseBlankVPN/releases/download/v0.8.178/os-blank-vpn-0.8.178-26.1-amd64.pkg) · [SHA-256](https://github.com/BlankNetworks/OPNSenseBlankVPN/releases/download/v0.8.178/os-blank-vpn-0.8.178-26.1-amd64.pkg.sha256) | [安装包](https://github.com/BlankNetworks/OPNSenseBlankVPN/releases/download/v0.8.178/os-blank-vpn-0.8.178-26.1-aarch64.pkg) · [SHA-256](https://github.com/BlankNetworks/OPNSenseBlankVPN/releases/download/v0.8.178/os-blank-vpn-0.8.178-26.1-aarch64.pkg.sha256) |
| 25.7 / FreeBSD 14 | [安装包](https://github.com/BlankNetworks/OPNSenseBlankVPN/releases/download/v0.8.178/os-blank-vpn-0.8.178-25.7-amd64.pkg) · [SHA-256](https://github.com/BlankNetworks/OPNSenseBlankVPN/releases/download/v0.8.178/os-blank-vpn-0.8.178-25.7-amd64.pkg.sha256) | [安装包](https://github.com/BlankNetworks/OPNSenseBlankVPN/releases/download/v0.8.178/os-blank-vpn-0.8.178-25.7-aarch64.pkg) · [SHA-256](https://github.com/BlankNetworks/OPNSenseBlankVPN/releases/download/v0.8.178/os-blank-vpn-0.8.178-25.7-aarch64.pkg.sha256) |

OPNsense 官方主要提供 x86-64 镜像。ARM64 需要兼容的社区 OPNsense 镜像，以及可提供相应依赖的 OPNsense 软件源。25.7 和 26.1 的安装包已通过自动化兼容性检查，但这些旧版本的 VPN、DNS 和 Kill Switch 功能仍需在实体路由器上进一步验证。不要把 ARM64 安装包用于 Linux、OpenWrt 或 32 位 ARM。

## 首次设置

| 用途 | 操作 |
| --- | --- |
| 局域网设备 | 在 **VPN Login** 或 **Proxy Login** 添加服务器。在 **Local Network** 选择 LAN/VLAN 接口、覆盖范围和设备出口，再启用路由。|
| 新设备的默认连接 | 在 **Local Network → Default Connection** 为未设置单独规则的局域网设备选择本地 ISP、阻断互联网、VPN/代理或带基础出口的 Multi-Path。仅保存设备名称仍会继承默认连接；明确选择的设备路由优先。保存路由后，路由器会清除受影响的连接状态和 Blank VPN 管理的 DNS 缓存；手机或应用自身的缓存仍需在设备上刷新。|
| OpenVPN | 在 **VPN Login → OpenVPN** 上传提供商的 `.ovpn` 客户端配置，或展开手动配置。保存后，可在设备、群组或 Multi-Path 中选择该服务器。|
| IVPN | 使用账户 ID 和动态验证码登录后，可添加一个 WireGuard 隧道；此功能目前不会自动轮换 IVPN 密钥。长期运行的路由器连接建议从 [IVPN OpenVPN 配置生成器](https://www.ivpn.net/en/openvpn-config/)下载当前 `.ovpn` 文件，在 **VPN Login → OpenVPN** 选择 IVPN 并上传。VPN 用户名填写区分大小写的 IVPN 账户 ID，密码填写任意非空字符串。如果配置文件和表单都没有指定 DNS，插件使用 IVPN 的 OpenVPN DNS `10.0.254.1`。|
| Tailscale 设备 | 单独安装并连接 Tailscale。在 OPNsense 中启用 **Advertise Exit Node** 和 **Disable SNAT**，关闭 **Accept DNS**；在 Tailscale 管理后台批准出口节点，并在客户端选择该节点。按[英文详细指南](README.md#assign-a-tailscale-peer)设置 DNS，然后在 **Tailscale Network** 为设备指定出口。|
| Tor | 在 **TOR Login** 启用 Tor。界面会显示本地 Wi-Fi 和 Tailscale 的实际 SOCKS5 地址与端口；Tor 关闭时这两个入口也会关闭。访问 `.onion` 网站的浏览器必须使用相应的 SOCKS5 配置，并关闭代理失败后的直连回退。|
| Tor 公共出口托管 | 在 **TOR Login → Host Exit Node** 中单独配置。默认关闭；启用前需确认公网地址、入站端口转发和网络服务商政策。|

Snowflake 代理帮助受审查地区的用户接入 Tor，但它不是 Tor 出口中继。Tor Project 提供 [FreeBSD 独立运行指南](https://community.torproject.org/relay/setup/snowflake/standalone/freebsd/)；Blank VPN 尚未在支持的 OPNsense 固件上验证安装、重启维护及 WebRTC/NAT 连通性，因此目前不提供 Snowflake 开关。

Tailscale 的全局 DNS 覆盖会影响整个 tailnet，包括未设置 Blank VPN 规则的设备。启用后，请在客户端检查公网 IP 和 DNS 解析结果。浏览器自带的加密 DNS 需要单独配置，路由器对 53 端口的重定向不能控制它。

## 路由和连接测试

**VPN Login** 保存的服务器出现在 **Group Lists → VPN Servers**；**Proxy Login** 保存的服务器出现在 **Proxy Servers**。Tor 是独立出口，不属于服务器群组。在 **Local Network** 和 **Tailscale Network** 中，可将设备设为本地 ISP、阻断互联网、单一服务器，或带基础出口的 Multi-Path。**Multi-Path Settings** 中的目标列表可为两种网络上的指定设备选择其他出口。

如果电视应用使用路由器未看到的缓存地址或加密 DNS，只有域名列表的 Multi-Path 可能漏掉部分连接。可为该设备选择带基础 VPN 或群组的 Multi-Path，使未匹配其他列表的互联网流量走基础出口；该设备的其他应用也会使用此路径。断线保护关闭时，基础出口故障仍可能回退到 WAN。

**Test** 和 **Test All** 检查路由器能否通过所选服务器完成 HTTPS 请求。测试成功不等于客户端已经使用该出口；设置后还应在该设备上检查公网 IP、DNS 和所需的网站。对必须在隧道断开时停止联网的设备启用 **Kill Switch**。如果基础隧道失效，它会阻止普通流量直接改走 ISP；Multi-Path 目标也会按各自出口的状态保护。先用一台测试设备验证规则，再扩大覆盖范围。[英文路由与 Kill Switch 说明](README.md#choose-routing-coverage)

路由器会保存当前自定义 Multi-Path 列表中最多 8,192 个最近学习到的公网 IPv4 地址，并在重启后为本地网络和 Tailscale 恢复对应列表。快照一天后过期。应用程序通过加密 DNS 获取、而路由器从未学习到的地址无法恢复；遇到这种情况，请刷新客户端 DNS，或为该设备设置基础 VPN 以覆盖全部流量。

## 更新与备份

在 **System Settings → Package updates** 中检查并安装 Blank VPN 插件更新。**Proxy Login → Core updates and storage** 单独检查代理核心的已安装版本和可用更新。**TOR Login** 单独检查 OPNsense 软件源中的 `os-tor` 和 `tor`；仅当更新计划只涉及这两个包时才可在该页面安装。更新可能使受影响的连接短暂重连。

备份时同时保存 OPNsense 的配置文件和 **System Settings** 中受密码保护的 Blank VPN 私有数据备份。前者包含原生 VPN 和设备规则；后者包含登录、订阅、服务器名称及大型自定义列表。请妥善保管配置、备份密码和私钥。[英文备份与恢复说明](README.md#back-up-and-restore-routing-settings)

有关协议限制、源码构建、隐私验证和完整变更历史，请参阅[英文详细文档](README.md)、[代理协议说明](PROXY_SUPPORT.md)、[核心更新说明](CORE_UPDATES.md)和[版本记录](RELEASE_NOTES.md)。
