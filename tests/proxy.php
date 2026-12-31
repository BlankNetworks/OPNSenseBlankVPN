<?php

declare(strict_types=1);

use OPNsense\BlankVpn\ProxyCatalog;
use OPNsense\BlankVpn\ProxyCores;
use OPNsense\BlankVpn\ProxyImport;
use OPNsense\BlankVpn\ProxyRuntime;
use OPNsense\BlankVpn\VpnProviders;

foreach (['Policy', 'ProxyCatalog', 'ProxyCores', 'ProxyImport', 'ProxyRuntime', 'VpnProviders'] as $file) {
    require __DIR__ . '/../src/opnsense/mvc/app/library/OPNsense/BlankVpn/' . $file . '.php';
}

function assertProxy(bool $valid, string $reason): void
{
    if (!$valid) {
        throw new RuntimeException($reason);
    }
}

function proxyNode(string $body): array
{
    return array_values(ProxyImport::parse($body)['nodes'])[0];
}

function rejectProxy(string $body): void
{
    try {
        ProxyImport::parse($body);
    } catch (DomainException) {
        return;
    }
    throw new RuntimeException('An unsafe or invalid proxy configuration was accepted.');
}

$coreModeFile = tempnam(sys_get_temp_dir(), 'blankvpn-core-mode-');
if ($coreModeFile === false) {
    throw new RuntimeException('Could not create the core mode fixture.');
}
try {
    assertProxy(ProxyCores::distributionMode($coreModeFile) === 'blank-release',
        'Core management must default to the standalone Blank release mode.');
    file_put_contents($coreModeFile, "opnsense-packages\n");
    assertProxy(ProxyCores::distributionMode($coreModeFile) === 'opnsense-packages',
        'An upstream plugin marker must select OPNsense package-managed cores.');
    file_put_contents($coreModeFile, "unexpected\n");
    assertProxy(ProxyCores::distributionMode($coreModeFile) === 'blank-release',
        'An invalid package mode marker must not change the standalone core updater.');
} finally {
    unlink($coreModeFile);
}
$signingKey = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
assertProxy($signingKey !== false, 'Create a disposable catalog signing key.');
$publicKey = openssl_pkey_get_details($signingKey)['key'] ?? '';
$keyPath = tempnam(sys_get_temp_dir(), 'blankvpn-catalog-key-');
assertProxy($keyPath !== false && file_put_contents($keyPath, $publicKey) !== false,
    'Write the disposable public key.');
try {
    $catalogBody = '{"schema":1,"cores":{}}';
    assertProxy(openssl_sign($catalogBody, $signature, $signingKey, OPENSSL_ALGO_SHA256),
        'Sign a disposable catalog fixture.');
    assertProxy(ProxyCores::verifyCatalog($catalogBody, base64_encode($signature), $keyPath) &&
        !ProxyCores::verifyCatalog($catalogBody . ' ', base64_encode($signature), $keyPath) &&
        !ProxyCores::verifyCatalog($catalogBody, base64_encode(str_repeat('x', 384)), $keyPath),
        'Accept only a signature by the pinned catalog key for the exact catalog bytes.');
} finally {
    unlink($keyPath);
}

$plainSocks = proxyNode('socks5://192.0.2.8:1080');
assertProxy($plainSocks['id'] === proxyNode('socks5h://192.0.2.8:1080')['id'],
    'Remote DNS SOCKS links must keep the existing node identity.');
$tlsSocks = proxyNode('socks5://test%40account:secret%3Apass@192.0.2.8:443?tls=true&sni=example.com&udp=1');
$httpsProxy = ProxyImport::manual('URnetwork · Test', 'https', 'token.proxy.example', '443', '', '', '', '');
$publicHttps = (new ReflectionMethod(ProxyCatalog::class, 'publicNode'))->invoke(null, $httpsProxy);
assertProxy($httpsProxy['config']['type'] === 'http' && $httpsProxy['config']['tls'] === true &&
    $publicHttps['protocol'] === 'https' && !isset($publicHttps['config']),
    'Show an encrypted HTTP proxy as HTTPS without exposing its private configuration.');
$httpsProxy['provider'] = 'urnetwork';
$publicUr = (new ReflectionMethod(ProxyCatalog::class, 'publicNode'))->invoke(null, $httpsProxy);
assertProxy(($publicUr['provider'] ?? '') === 'urnetwork' && !isset($publicUr['config']) &&
    !str_contains(json_encode($publicUr, JSON_THROW_ON_ERROR), 'token.proxy.example'),
    'Show the URnetwork provider in routing choices without exposing its proxy credential.');
$legacyUr = ProxyImport::manual('Old URnetwork', 'https', 'token.by-us-edge.bringyour.com',
    '443', '', '', '', '');
$publicLegacyUr = (new ReflectionMethod(ProxyCatalog::class, 'publicNode'))->invoke(null, $legacyUr);
assertProxy(($publicLegacyUr['provider'] ?? '') === 'urnetwork' &&
    !str_contains(json_encode($publicLegacyUr, JSON_THROW_ON_ERROR), 'token.by-us-edge'),
    'Existing URnetwork HTTPS proxies must appear in the URnetwork routing section.');
assertProxy(ProxyCatalog::subscriptionTunnel(['subscriptionTunnel' => ['enabled' => true, 'id' => 'vpn-a']]) ===
    ['enabled' => true, 'id' => 'vpn-a'] &&
    ProxyCatalog::subscriptionTunnel(['nodes' => [], 'feeds' => []]) === ['enabled' => false, 'id' => ''],
    'Subscription-only tunnel selection must be a private, disabled-by-default catalog setting.');
$subscriptionProxyNode = new ReflectionMethod(ProxyCatalog::class, 'subscriptionProxyNode');
assertProxy($subscriptionProxyNode->invoke(null, 'proxy-' . $tlsSocks['id'],
    ['nodes' => [$tlsSocks['id'] => $tlsSocks]]) === $tlsSocks['id'] &&
    $subscriptionProxyNode->invoke(null, 'vpn-a', ['nodes' => []]) === null,
    'A saved proxy may be selected by its stable node identity without an assigned device tunnel.');
foreach ([['disabled' => true] + $tlsSocks, ['provider' => 'tor'] + $tlsSocks] as $unavailable) {
    try {
        $subscriptionProxyNode->invoke(null, 'proxy-' . $tlsSocks['id'],
            ['nodes' => [$tlsSocks['id'] => $unavailable]]);
        throw new RuntimeException('An unavailable subscription proxy was accepted.');
    } catch (DomainException) {
        // A disabled proxy and Tor's internal route are not subscription exits.
    }
}
assertProxy($tlsSocks['config']['username'] === 'test@account' &&
    $tlsSocks['config']['password'] === 'secret:pass' && $tlsSocks['config']['tls'] === true &&
    $tlsSocks['config']['name-cert-verify'] === 'example.com' && $tlsSocks['config']['udp'] === true,
    'SOCKS5 links should preserve decoded credentials and TLS and UDP settings.');
assertProxy($tlsSocks['id'] === ProxyImport::manual('TLS SOCKS', 'socks5', '192.0.2.8', '443',
    'test@account', 'secret:pass', '', 'tls=true&sni=example.com&udp=true')['id'], 'Manual SOCKS5 settings must match link import.');
rejectProxy('socks5://192.0.2.8:1080?sni=example.com');
rejectProxy('socks5://192.0.2.8:1080?tls=invalid');
rejectProxy('socks5://192.0.2.8:1080?skip-cert-verify=true');

$greet = new ReflectionMethod(ProxyRuntime::class, 'socksGreeting');
foreach ([
    ["\x05\x00", '', '', 'without authentication'],
    ["\x05\xff", 'user', 'pass', 'refused'],
    ["\x05\x02\x01\x00", 'user', 'pass', 'accepted the username'],
    ["\x05\x02\x01\x01", 'user', 'pass', 'rejected the username'],
    ['HT', '', '', 'valid SOCKS5 greeting']
] as [$reply, $username, $password, $detail]) {
    [$client, $server] = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
    fwrite($server, $reply);
    assertProxy(str_contains($greet->invoke(null, $client, $username, $password), $detail),
        'SOCKS5 diagnostics must report the upstream greeting or authentication stage.');
    fclose($client);
    fclose($server);
}

$largeLinks = array_map(static fn (int $port): string => "socks5://192.0.2.8:$port", range(10000, 11200));
$largeImport = ProxyImport::parse(base64_encode(implode("\n", $largeLinks)));
assertProxy(count($largeImport['nodes']) === 1201 && $largeImport['skipped'] === 0,
    'A subscription with more than 1,000 distinct SOCKS5 links must import completely.');
$structuredSocks = proxyNode('{"proxies":[{"name":"Clash SOCKS","type":"socks","server":"192.0.2.8","port":1080}]}');
assertProxy($structuredSocks['protocol'] === 'socks5' && $structuredSocks['config']['type'] === 'socks5',
    'A Clash SOCKS alias must import and display as SOCKS5.');
$providedDns = proxyNode(json_encode(['dns' => ['default-nameserver' => ['4.4.4.4'],
    'nameserver' => ['223.5.5.5', 'https://dns.example/dns-query#provider', 'system', '223.5.5.5']],
    'proxies' => [['name' => 'DNS source', 'type' => 'socks5', 'server' => '192.0.2.8', 'port' => 1080]]],
    JSON_THROW_ON_ERROR));
assertProxy(($providedDns['autoDns'] ?? []) === ['tcp://223.5.5.5', 'https://dns.example/dns-query'] &&
    ProxyCatalog::autoDns($providedDns) === $providedDns['autoDns'],
    'Automatic client DNS inherits only supported subscription nameservers, without its bootstrap DNS or proxy label.');
assertProxy(ProxyCatalog::autoDns(['config' => ['dns' => ['10.0.0.53']]]) === ['tcp://10.0.0.53'],
    'Automatic client DNS accepts a provider-supplied IPv4 DNS server through the proxy.');
assertProxy(ProxyImport::dnsResolvers(['http://bad.example/dns-query', 'https://user:secret@bad.example/dns-query',
    'udp://1.1.1.1', 'https://dns.example/dns-query?token=secret']) === [],
    'An automatic resolver must not use unsupported transports or credentials.');

$uuid = 'e823f0a1-0f99-4ed1-aa0d-f5b05ae75e19';
$ss = 'ss://' . rtrim(strtr(base64_encode('aes-256-gcm:fixture-pass'), '+/', '-_'), '=') . '@192.0.2.2:1234#Example';
$legacy = 'ssr://' . rtrim(strtr(base64_encode('192.0.2.3:443:origin:aes-256-cfb:plain:' .
    rtrim(base64_encode('fixture-pass'), '=')), '+/', '-_'), '=');
$vless = "vless://{$uuid}@192.0.2.4:443?type=xhttp&security=tls&sni=example.com&path=%2Fproxy#XHTTP";
$vmess = 'vmess://' . base64_encode(json_encode(['v' => '2', 'add' => '192.0.2.5', 'port' => '443',
    'id' => $uuid, 'aid' => '0', 'net' => 'ws', 'type' => 'none', 'host' => 'example.com', 'path' => '/ws']));
$ss2022 = 'ss://' . rawurlencode('2022-blake3-aes-128-gcm:' . base64_encode(str_repeat('x', 16))) . '@192.0.2.8:443';
$ssCfb = 'ss://' . rtrim(base64_encode('aes-128-cfb:fixture-pass'), '=') . '@192.0.2.8:8443#Legacy CFB';
$ssRc4 = 'ss://' . rtrim(base64_encode('rc4-md5:fixture-pass'), '=') . '@192.0.2.8:8444#Legacy RC4';
$list = base64_encode(implode("\n", [$ss, $legacy, $vless, $vmess, 'https://user:pass@192.0.2.6:8443', 'unknown://host']));
$result = ProxyImport::parse($list);
assertProxy(count($result['nodes']) === 5 && $result['skipped'] === 1, 'Recognize each supported subscription node independently.');
assertProxy(proxyNode($ss)['id'] === proxyNode(str_replace('#Example', '#Changed', $ss))['id'], 'An alias change must preserve node identity.');
assertProxy(proxyNode($ss)['id'] !== proxyNode($ss2022)['id'], 'Different upstream configuration needs a different identity.');
assertProxy(proxyNode($legacy)['legacy'], 'Identify SSR as legacy.');
$plainSsr = 'ssr://192.0.2.3:443:origin:aes-256-cfb:plain:' .
    rtrim(base64_encode('fixture-pass'), '=') . '/?remarks=' .
    rawurlencode(base64_encode('Fixture SSR')) . '# Source label';
assertProxy(proxyNode($plainSsr)['id'] === proxyNode($legacy)['id'] &&
    proxyNode($plainSsr)['name'] === 'Fixture SSR',
    'Decoded SSR subscription links preserve their server and remarks without changing node identity.');
$plainSsrWithoutRemarks = 'ssr://192.0.2.3:443:origin:aes-256-cfb:plain:' .
    rtrim(base64_encode('fixture-pass'), '=') . '# Source label';
assertProxy(proxyNode($plainSsrWithoutRemarks)['name'] === 'Source label',
    'Decoded SSR links use the fragment when no remarks field is present.');
assertProxy(proxyNode($vless)['core'] === 'xray', 'XHTTP uses Xray.');
assertProxy(proxyNode($vmess)['config']['network'] === 'ws', 'VMess subscription carries WebSocket settings.');
assertProxy(proxyNode($ss2022)['config']['cipher'] === '2022-blake3-aes-128-gcm', 'Preserve Shadowsocks 2022 method.');
assertProxy(proxyNode($ssCfb)['legacy'] && proxyNode($ssCfb)['config']['cipher'] === 'aes-128-cfb' &&
    proxyNode($ssRc4)['legacy'] && proxyNode($ssRc4)['config']['cipher'] === 'rc4-md5',
    'Import legacy Shadowsocks CFB and RC4 methods without mistaking them for unreachable servers.');
assertProxy(proxyNode('hysteria2://fixture-pass@192.0.2.7:443?sni=example.com')['protocol'] === 'hysteria2', 'Hysteria2 link');
assertProxy(proxyNode("tuic://{$uuid}:fixture-pass@192.0.2.9:443?sni=example.com")['protocol'] === 'tuic', 'TUIC link');
rejectProxy("trojan://secret@192.0.2.8:443?allowInsecure=1");
rejectProxy('{"proxies":[{"name":"bad","type":"socks5","server":"192.0.2.2","port":1080,"dialer-proxy":"DIRECT"}]}');
rejectProxy('{"outbounds":[{"type":"ssh","server":"192.0.2.2","server_port":22,"private_key_path":"/etc/key"}]}');
rejectProxy('{"outbounds":[{"type":"ssh","server":"192.0.2.2","server_port":22,"private_key":"../../secret"}]}');
rejectProxy('{"outbounds":[{"protocol":"freedom","settings":{}}]}');

$manual = ProxyImport::manual('Manual', 'hysteria2', '2001:db8::1', '443', '', 'fixture:@ secret', '', 'sni=example.com');
assertProxy($manual['host'] === '2001:db8::1' && $manual['config']['password'] === 'fixture:@ secret',
    'Manual proxy entry preserves IPv6 endpoints and credentials.');
$manualReality = ProxyImport::manual('REALITY', 'vless', '192.0.2.2', '443', $uuid, '', '',
    'security=reality&sni=example.com&pbk=fixture&sid=0123&fp=chrome');
assertProxy($manualReality['config']['reality-opts']['short-id'] === '0123', 'Manual REALITY parameters are preserved.');
assertProxy(ProxyCatalog::subscriptionUsage('Upload=12; download=34; total=100; expire=1798761600') ===
    ['upload' => 12, 'download' => 34, 'total' => 100, 'expire' => 1798761600], 'Read quota and expiry headers.');
assertProxy(ProxyCatalog::subscriptionUsage('upload=1; upload=2; total=9223372036854775808; expire=-1; download=0') ===
    ['download' => 0], 'Ignore duplicate, overflowed and negative metadata.');
$nextRefresh = new ReflectionMethod(ProxyCatalog::class, 'nextRefresh');
$feedClock = 1767225600;
assertProxy($nextRefresh->invoke(null, ['auto' => false, 'updated' => $feedClock]) === null &&
    $nextRefresh->invoke(null, ['auto' => true, 'updated' => $feedClock, 'attempted' => $feedClock]) === $feedClock + 21600 &&
    $nextRefresh->invoke(null, ['auto' => true, 'updated' => 0, 'attempted' => $feedClock]) === $feedClock + 900,
    'Automatic refresh preserves the six-hour cadence and backs off after a failed attempt.');
$bootRefresh = new ReflectionMethod(ProxyCatalog::class, 'bootRefreshDue');
$bootAt = $feedClock + 100;
assertProxy($bootRefresh->invoke(null, ['auto' => false, 'updated' => $feedClock], $bootAt, $bootAt + 60) &&
    !$bootRefresh->invoke(null, ['auto' => true, 'updated' => $bootAt + 20], $bootAt, $bootAt + 60) &&
    !$bootRefresh->invoke(null, ['auto' => true, 'updated' => $feedClock, 'attempted' => $bootAt + 30],
        $bootAt, $bootAt + 60) &&
    $bootRefresh->invoke(null, ['auto' => true, 'updated' => $feedClock, 'attempted' => $bootAt + 30],
        $bootAt, $bootAt + 930),
    'Each saved subscription refreshes after boot, with no duplicate successful pull or rapid failure loop.');

$savedNode = proxyNode($ss);
$id = $savedNode['id'];
$catalogData = ['nodes' => [$id => ['name' => 'My server', 'customName' => true, 'sources' => ['manual']] + $savedNode]];
$replaceNodes = new ReflectionMethod(ProxyCatalog::class, 'replaceNodes');
$replaceNodes->invokeArgs(null, [&$catalogData, 'feed', [$id => $savedNode], []]);
assertProxy($catalogData['nodes'][$id]['name'] === 'My server' && $catalogData['nodes'][$id]['config'] === $savedNode['config'] &&
    $catalogData['nodes'][$id]['sources'] === ['manual', 'feed'], 'Subscription refresh must preserve custom names and identity.');
$catalogData['nodes'][$id]['disabled'] = true;
$replaceNodes->invokeArgs(null, [&$catalogData, 'feed', [$id => $savedNode], []]);
assertProxy($catalogData['nodes'][$id]['disabled'] === true, 'Subscription refresh must preserve a disabled server.');
$subscriptionData = ['nodes' => [$id => ['sources' => ['feed']] + $savedNode],
    'subscriptionTunnel' => ['enabled' => true, 'id' => 'proxy-' . $id]];
$replaceNodes->invokeArgs(null, [&$subscriptionData, 'feed', [], []]);
assertProxy(isset($subscriptionData['nodes'][$id]),
    'A subscription refresh must retain a saved proxy selected for subscription downloads.');
assertProxy(ProxyCatalog::serverName('  My SOCKS5 server  ') === 'My SOCKS5 server', 'Trim a custom server name.');

$nordIdentity = ['privateKey' => base64_encode(str_repeat('n', 32)), 'address' => '10.5.0.2/32',
    'dns' => ['103.86.96.100', '103.86.99.100']];
$nordRelay = ['name' => 'Nord Chicago', 'ipv4' => '1.0.0.1', 'port' => 51820,
    'publicKey' => base64_encode(str_repeat('c', 32))];
$chicago = VpnProviders::nordProxyNode($nordIdentity, $nordRelay, 'us123.nordvpn.com');
$tokyo = VpnProviders::nordProxyNode($nordIdentity, array_replace($nordRelay, [
    'name' => 'Nord Tokyo', 'ipv4' => '1.1.1.1', 'publicKey' => base64_encode(str_repeat('t', 32)),
]), 'jp456.nordvpn.com');
assertProxy($chicago['id'] !== $tokyo['id'] && $chicago['config']['ip'] === $tokyo['config']['ip'] &&
    $chicago['config']['private-key'] === $tokyo['config']['private-key'] &&
    $chicago['config']['udp'] && $chicago['config']['remote-dns-resolve'],
    'Distinct NordVPN relays must retain the same address and identity inside independent UDP-capable WireGuard stacks.');
assertProxy($chicago['providerLocation'] === 'us123.nordvpn.com' && $chicago['providerServer'] === 'Nord Chicago',
    'Save the verified server hostname and display name separately.');

$managedData = ['nodes' => []];
$chicagoId = $chicago['id'];
$tokyoId = $tokyo['id'];
$manualNord = array_diff_key($chicago, array_flip(['provider', 'providerLocation', 'providerServer']));
$replaceNodes->invokeArgs(null, [&$managedData, 'manual', [$chicagoId => $manualNord], []]);
$replaceNodes->invokeArgs(null, [&$managedData, 'managed-nord', [$chicagoId => $chicago], []]);
$replaceNodes->invokeArgs(null, [&$managedData, 'managed-nord', [$tokyoId => $tokyo], []]);
$replaceNodes->invokeArgs(null, [&$managedData, 'feed', [$tokyoId => ['name' => 'Feed name'] + $tokyo], []]);
$managedNodes = new ReflectionMethod(ProxyCatalog::class, 'managedNordNodes');
$managed = $managedNodes->invoke(null, $managedData, null);
assertProxy(count($managed) === 2 && $managed[$tokyoId]['name'] === 'Nord Tokyo' &&
    $managed[$tokyoId]['provider'] === 'nord' && $managed[$tokyoId]['sources'] === ['managed-nord'] &&
    !str_contains(json_encode($managed, JSON_THROW_ON_ERROR), $nordIdentity['privateKey']) &&
    !isset($managed[$tokyoId]['config']), 'Show managed NordVPN metadata without accepting feed changes or exposing credentials.');
assertProxy(array_keys($managedNodes->invoke(null, $managedData, 'us123.nordvpn.com')) === [$chicagoId],
    'Look up a saved managed exit by server hostname.');

$dropManagedNord = new ReflectionMethod(ProxyCatalog::class, 'dropManagedNord');
$dropManagedNord->invokeArgs(null, [&$managedData, $chicagoId]);
$dropManagedNord->invokeArgs(null, [&$managedData, $tokyoId]);
assertProxy($managedData['nodes'][$chicagoId]['sources'] === ['manual'] &&
    !isset($managedData['nodes'][$chicagoId]['provider'], $managedData['nodes'][$tokyoId]),
    'Removing a managed exit must retain a pre-existing manual import and delete a managed-only exit.');

$mystConfig = ['privateKey' => base64_encode(str_repeat('m', 32)),
    'publicKey' => base64_encode(str_repeat('p', 32)), 'ipv4' => '1.1.1.1', 'port' => 51820,
    'address' => '10.10.0.2/32', 'address6' => 'fd00::2/128', 'dns' => ['9.9.9.9'],
    'keepalive' => 25, 'presharedKey' => '', 'mtu' => 1420];
$mystLocation = 'residential-jp-' . str_repeat('a', 24);
$mystNode = VpnProviders::mysteriumProxyNode($mystConfig, $mystLocation, 'Japan Residential');
assertProxy($mystNode['core'] === 'mihomo' && $mystNode['config']['ipv6'] === 'fd00::2' &&
    $mystNode['config']['allowed-ips'] === ['0.0.0.0/0', '::/0'] &&
    $mystNode['config']['private-key'] === $mystConfig['privateKey'],
    'Additional Mysterium locations need isolated dual-stack WireGuard sessions.');
$mystData = ['nodes' => []];
$replaceNodes->invokeArgs(null, [&$mystData, 'managed-mysterium', [$mystNode['id'] => $mystNode], []]);
$managedMyst = new ReflectionMethod(ProxyCatalog::class, 'managedMysteriumNodes');
$publicMyst = $managedMyst->invoke(null, $mystData, null);
assertProxy(count($publicMyst) === 1 && $publicMyst[$mystNode['id']]['provider'] === 'mysterium' &&
    !str_contains(json_encode($publicMyst, JSON_THROW_ON_ERROR), $mystConfig['privateKey']),
    'Show additional Mysterium VPN servers without exposing their keys.');
foreach ([$publicMyst[$mystNode['id']], $chicago, ['id' => 'invalid'] + $mystNode] as $invalidCandidate) {
    try {
        ProxyRuntime::testMysteriumCandidate($invalidCandidate);
        throw new RuntimeException('The candidate test accepted a public, foreign, or malformed node.');
    } catch (DomainException $error) {
        assertProxy(str_contains($error->getMessage(), 'newly provisioned Mysterium'),
            'Reject invalid Mysterium candidates before acquiring a temporary slot.');
    }
}
$dropManagedVpn = new ReflectionMethod(ProxyCatalog::class, 'dropManagedVpn');
$dropManagedVpn->invokeArgs(null, [&$mystData, $mystNode['id']]);
assertProxy($mystData['nodes'] === [], 'Removing a managed Mysterium server must remove its isolated session.');

$subscriptionEndpoint = new ReflectionMethod(ProxyCatalog::class, 'endpoint');
$subscriptionAddresses = new ReflectionMethod(ProxyCatalog::class, 'publicAddresses');
assertProxy($subscriptionEndpoint->invoke(null, 'https://Example.com:8443/feed?token=private') ===
    ['example.com', 8443, 'Example.com'], 'Read a normal HTTPS subscription endpoint.');
assertProxy($subscriptionAddresses->invoke(null, '1.1.1.1') === ['1.1.1.1'] &&
    $subscriptionAddresses->invoke(null, '2606:4700:4700::1111') === ['2606:4700:4700::1111'],
    'Pin public IPv4 and IPv6 addresses.');
foreach (['127.0.0.1', '10.0.0.1', '224.0.0.1', '::ffff:127.0.0.1', '64:ff9b::7f00:1', '2002:7f00:1::1', 'ff02::1'] as $address) {
    try {
        $subscriptionAddresses->invoke(null, $address);
        throw new RuntimeException('Subscription fetch accepted a non-public or translated destination.');
    } catch (DomainException) {
    }
}
foreach (['http://example.com/list', 'https://name:secret@example.com/list', 'https://example.com./list'] as $url) {
    try {
        $subscriptionEndpoint->invoke(null, $url);
        throw new RuntimeException('Subscription fetch accepted an invalid redirect target.');
    } catch (DomainException) {
    }
}

$catalog = ProxyCores::parseCatalog((string)file_get_contents(__DIR__ . '/../src/share/blankvpn/core-catalog.json'), 'amd64');
assertProxy((new ReflectionMethod(ProxyCores::class, 'reportedSingBoxVersion'))->invoke(null,
    "sing-box version 1.14.4\nEnvironment: go1.25") === '1.14.4' &&
    (new ReflectionMethod(ProxyCores::class, 'reportedSingBoxVersion'))->invoke(null, 'unknown executable') === null,
    'A system sing-box install must report its actual version and never show an invented version.');
assertProxy(ProxyCores::releaseUrl('mihomo', $catalog['mihomo'], 'amd64') ===
    'https://github.com/BlankNetworks/OPNSenseBlankVPN/releases/download/cores-mihomo-v1.19.34/mihomo-1.19.34-freebsd-amd64.gz' &&
    str_contains(ProxyCores::releaseUrl('tun2socks', $catalog['tun2socks'], 'amd64'), '/tun2socks-2.7.0-freebsd-amd64.zip') &&
    str_contains(ProxyCores::releaseUrl('xray', $catalog['xray'], 'amd64'), '/xray-26.11.9-freebsd-amd64.zip') &&
    ProxyCores::releaseUrl('sing-box', $catalog['sing-box'], 'amd64') ===
    'https://github.com/BlankNetworks/OPNSenseBlankVPN/releases/download/cores-sing-box-v1.14.7/sing-box-1.14.7-freebsd-amd64.gz',
    'Approved core downloads must come from Blank hosted release assets.');
try {
    ProxyCores::releaseUrl('mihomo', array_replace($catalog['mihomo'], ['source' => 'upstream']), 'amd64');
    throw new RuntimeException('A direct upstream core download was accepted.');
} catch (DomainException) {
}
try {
    ProxyCores::releaseUrl('mihomo', array_replace($catalog['mihomo'], ['asset' => '../../unexpected']), 'amd64');
    throw new RuntimeException('An unexpected asset path was accepted.');
} catch (DomainException) {
}
$armCatalog = ProxyCores::parseCatalog((string)file_get_contents(
    __DIR__ . '/../src/share/blankvpn/core-catalog-aarch64.json'
), 'aarch64');
assertProxy(str_ends_with(ProxyCores::releaseUrl('xray', $armCatalog['xray'], 'aarch64'), 'xray-26.11.9-freebsd-aarch64.zip') &&
    str_contains(ProxyCores::releaseUrl('mihomo', $armCatalog['mihomo'], 'aarch64'), 'cores-mihomo-v1.19.34-aarch64') &&
    ProxyCores::releaseUrl('sing-box', $armCatalog['sing-box'], 'aarch64') ===
    'https://github.com/BlankNetworks/OPNSenseBlankVPN/releases/download/cores-sing-box-v1.14.7-aarch64/sing-box-1.14.7-freebsd-aarch64.gz',
    'ARM downloads must use their architecture-specific Blank hosted assets.');
try {
    ProxyCores::releaseUrl('mihomo', $catalog['mihomo'], 'aarch64');
    throw new RuntimeException('An amd64 asset was accepted on aarch64.');
} catch (DomainException) {
}
assertProxy(ProxyCores::uses(['core' => 'xray'], 'mihomo') && !ProxyCores::uses(['core' => 'xray'], 'sing-box'),
    'A core update must only affect the exits that use it.');

$route = ProxyRuntime::route('proxy-exit', 0, proxyNode($ss)['id'], 'test', 'mihomo', 'ss');
assertProxy(ProxyRuntime::activeTestRoute($route['node'], [
    'unrelated' => ProxyRuntime::route('unrelated', 1, str_repeat('b', 64), 'other', 'mihomo', 'ss'),
    $route['id'] => $route
], [$route['id']]) === $route &&
    ProxyRuntime::activeTestRoute($route['node'], [$route['id'] => $route], []) === null,
    'Proxy catalog tests reuse only an active route for the matching saved node.');
assertProxy(ProxyRuntime::assignedTestRoute($route['node'], [$route['id'] => $route], []) === $route &&
    ProxyRuntime::assignedTestRoute(str_repeat('c', 64), [$route['id'] => $route], []) === null,
    'An assigned but stopped proxy must be tested as the selected tunnel, never in a temporary slot.');
$dedicatedTor = ProxyRuntime::route('tor-exit', ProxyRuntime::TOR_SLOT, ProxyCatalog::torId(),
    'Tor network', 'mihomo', 'socks5');
assertProxy($dedicatedTor['interface'] === 'tun211' && $dedicatedTor['dnsPort'] === 46671 &&
    $dedicatedTor['socksPort'] === 47231,
    'Tor keeps its dedicated route outside saved proxy slots.');
$routeSchema = file_get_contents(__DIR__ . '/../src/opnsense/mvc/app/models/OPNsense/BlankVpn/BlankVpn.xml');
assertProxy(is_string($routeSchema) &&
    preg_match('/<proxyRoutes>.*?<slot type="IntegerField">.*?<MaximumValue>(\d+)<\/MaximumValue>.*?<\/slot>/s',
        $routeSchema, $slotLimit) === 1 && (int)$slotLimit[1] >= ProxyRuntime::TOR_SLOT,
    'The OPNsense route model must allow the dedicated Tor slot before saving an assignment.');
$testSlots = (new ReflectionClassConstant(ProxyRuntime::class, 'TEST_SLOTS'))->getValue();
$testRoute = new ReflectionMethod(ProxyRuntime::class, 'testRoute');
$mystTest = $testRoute->invoke(null, 20, $mystNode['id'], $mystNode);
$mystTestConfig = ProxyRuntime::configuration($mystTest, $mystNode)['mihomo'];
assertProxy($mystTestConfig['bind-address'] === '127.0.0.1' && $mystTestConfig['socks-port'] === 47820 &&
    $mystTestConfig['dns']['listen'] === '127.0.0.1:47800' && !$mystTestConfig['tun']['enable'] &&
    $mystTestConfig['dns']['nameserver'] === ['tcp://9.9.9.9#blankvpn-upstream'],
    'An unsaved Mysterium candidate must use isolated loopback listeners and DNS through its own session.');
$testRoutes = array_map(static fn (int $slot): array => $testRoute->invoke(null,
    $slot, str_repeat('a', 64), ['name' => 'test', 'core' => 'mihomo', 'protocol' => 'ss']
), $testSlots);
$savedRoutes = array_map(static fn (int $slot): array => ProxyRuntime::route(
    'saved', $slot, str_repeat('b', 64), 'saved', 'xray', 'vless'
), ProxyRuntime::savedSlots());
$testPorts = array_merge(...array_map(static fn (array $route): array =>
    [$route['proxyDns'], $route['socksPort'], $route['adapterPort']], $testRoutes));
$savedPorts = array_merge(...array_map(static fn (array $route): array =>
    [$route['proxyDns'], $route['socksPort'], $route['adapterPort']], $savedRoutes));
assertProxy($testSlots === [8, 9, 20, 21] && ProxyRuntime::SLOTS === 16 &&
    count(ProxyRuntime::savedSlots()) === ProxyRuntime::SLOTS &&
    !array_intersect([8, 9, 10, 20, 21, ProxyRuntime::TOR_SLOT], ProxyRuntime::savedSlots()) &&
    max(ProxyRuntime::savedSlots()) === 19 &&
    count(array_unique($testPorts)) === 12 &&
    !array_intersect($testPorts, $savedPorts) &&
    !in_array($dedicatedTor['socksPort'], array_column($testRoutes, 'socksPort'), true),
    'Sixteen saved routes preserve four isolated test slots, reserved DNS services and Tor slot.');
assertProxy(ProxyRuntime::isManagedInterface('tun200') &&
    ProxyRuntime::isManagedInterface('tun207') &&
    ProxyRuntime::isManagedInterface('tun211') &&
    ProxyRuntime::isManagedInterface('tun212') &&
    ProxyRuntime::isManagedInterface('tun219') &&
    !ProxyRuntime::isManagedInterface('tun208') &&
    !ProxyRuntime::isManagedInterface('tun210') &&
    !ProxyRuntime::isManagedInterface('tun220') &&
    !ProxyRuntime::isManagedInterface('tun2120'),
    'Firewall proxy interfaces must include every saved slot and Tor without accepting test or unrelated tunnels.');
$chicagoRoute = ProxyRuntime::route('nord-chicago', 1, $chicagoId, 'Nord Chicago', 'mihomo', 'wireguard');
$tokyoRoute = ProxyRuntime::route('nord-tokyo', 2, $tokyoId, 'Nord Tokyo', 'mihomo', 'wireguard');
$chicagoConfig = ProxyRuntime::configuration($chicagoRoute, $chicago)['mihomo'];
$tokyoConfig = ProxyRuntime::configuration($tokyoRoute, $tokyo)['mihomo'];
assertProxy($chicagoRoute['address'] !== $tokyoRoute['address'] &&
    $chicagoConfig['socks-port'] !== $tokyoConfig['socks-port'] &&
    $chicagoConfig['dns']['listen'] !== $tokyoConfig['dns']['listen'] &&
    $chicagoConfig['proxies'][0]['server'] !== $tokyoConfig['proxies'][0]['server'],
    'Keep router-visible addresses, listeners and NordVPN endpoints isolated across exits.');
$ssConfig = ProxyRuntime::configuration($route, proxyNode($ss));
assertProxy($ssConfig['mihomo']['rules'] === ['MATCH,blankvpn-upstream', 'MATCH,REJECT'],
    'Unsupported proxy protocols must fail closed.');
$torNode = ProxyImport::manual('Tor network', 'socks5', '127.0.0.1', '9050', '', '', '', '');
$torNode['id'] = ProxyCatalog::torId();
$torNode['config']['udp'] = false;
$torNode['provider'] = 'tor';
$torNode['sources'] = ['managed-tor'];
$torData = ['nodes' => [$torNode['id'] => $torNode]];
$torPublic = (new ReflectionMethod(ProxyCatalog::class, 'publicNode'))->invoke(null, $torNode);
assertProxy($torPublic['provider'] === 'tor' && !isset($torPublic['config']),
    'Show a Tor route in the VPN choices without exposing its internal proxy configuration.');
$replaceNodes->invokeArgs(null, [&$torData, 'feed', [$torNode['id'] => ['name' => 'Feed override'] + $torNode], []]);
assertProxy($torData['nodes'][$torNode['id']]['name'] === 'Tor network',
    'A subscription cannot replace the managed Tor route.');
$torConfig = ProxyRuntime::configuration(ProxyRuntime::route('tor-route', 3, $torNode['id'],
    'Tor network', 'mihomo', 'socks5'), $torNode)['mihomo'];
assertProxy($torConfig['proxies'][0]['server'] === '127.0.0.1' &&
    $torConfig['proxies'][0]['port'] === 9050 && $torConfig['proxies'][0]['udp'] === false &&
    $torConfig['dns']['nameserver'] === ['https://1.1.1.1/dns-query#blankvpn-upstream'],
    'The Tor route must use the local SOCKS listener, reject UDP, and send DNS through its upstream.');
assertProxy($ssConfig['mihomo']['allow-lan'] === false && !$ssConfig['mihomo']['tun']['enable'], 'No core-managed routing or exposed SOCKS port.');
assertProxy($ssConfig['mihomo']['dns']['default-nameserver'] === ['tls://1.1.1.1', 'tls://9.9.9.9'] &&
    $ssConfig['mihomo']['dns']['proxy-server-nameserver'] === ['tls://1.1.1.1', 'tls://9.9.9.9'],
    'Resolve proxy endpoints only with encrypted, IP-literal DNS bootstrap servers.');
assertProxy($ssConfig['mihomo']['dns']['ipv6'] === false &&
    $ssConfig['mihomo']['dns']['nameserver'] === [
        'https://9.9.9.9/dns-query#blankvpn-upstream',
        'https://8.8.8.8/dns-query#blankvpn-upstream'
    ],
    'Do not offer unsupported client IPv6 answers or use Alibaba DNS unless selected.');
$alibabaNode = $tlsSocks;
$alibabaNode['dnsMode'] = 'alibaba';
$alibabaConfig = ProxyRuntime::configuration(ProxyRuntime::route('alibaba', 12, $tlsSocks['id'],
    'Alibaba DNS', 'mihomo', 'socks5'), $alibabaNode)['mihomo'];
assertProxy($alibabaConfig['dns']['nameserver'] === ['https://223.5.5.5/dns-query#blankvpn-upstream'],
    'Alibaba DNS must be an explicit per-proxy selection.');
foreach (['quad9' => 'https://9.9.9.9/dns-query', 'google' => 'https://8.8.8.8/dns-query'] as $mode => $endpoint) {
    $selected = $tlsSocks;
    $selected['dnsMode'] = $mode;
    $config = ProxyRuntime::configuration(ProxyRuntime::route($mode, 12, $tlsSocks['id'],
        $mode . ' DNS', 'mihomo', 'socks5'), $selected)['mihomo'];
    assertProxy($config['dns']['nameserver'] === [$endpoint . '#blankvpn-upstream'],
        'The selected client DNS provider must stay inside the upstream proxy.');
}
$customNode = $tlsSocks;
$customNode['dnsMode'] = 'custom';
$customNode['dnsCustom'] = ProxyCatalog::dnsCustom('1.1.1.1');
assertProxy(ProxyCatalog::dnsCustom('https://dns.google/dns-query') === 'https://dns.google/dns-query',
    'A custom DNS-over-HTTPS URL may use a hostname.');
$customConfig = ProxyRuntime::configuration(ProxyRuntime::route('custom', 12, $tlsSocks['id'],
    'Custom DNS', 'mihomo', 'socks5'), $customNode)['mihomo'];
assertProxy($customConfig['dns']['nameserver'] === ['https://1.1.1.1/dns-query#blankvpn-upstream'],
    'A custom DNS-over-HTTPS resolver must stay inside the upstream proxy.');
foreach (['http://1.1.1.1/dns-query', 'https://user:pass@dns.example/dns-query',
    'https://dns.example/dns-query#DIRECT', 'https://dns.example/dns-query?token=secret',
    'https://dns.example', 'https://dns.example/dns-query' . "\n" . '#DIRECT'] as $unsafeDns) {
    try {
        ProxyCatalog::dnsCustom($unsafeDns);
        throw new RuntimeException('An unsafe custom DNS address was accepted.');
    } catch (DomainException) {
    }
}
$dnsResponse = new ReflectionMethod(ProxyRuntime::class, 'clientDnsResponseOk');
$dnsId = "\x12\x34";
$dnsHeader = $dnsId . pack('n5', 0x8180, 1, 1, 0, 0);
assertProxy($dnsResponse->invoke(null, $dnsHeader, "\x12\x35") === false,
    'A proxy DNS health response must match the outstanding query ID.');
assertProxy($dnsResponse->invoke(null, $dnsHeader, $dnsId) &&
    !$dnsResponse->invoke(null, $dnsId . pack('n5', 0x8182, 1, 1, 0, 0), $dnsId) &&
    !$dnsResponse->invoke(null, $dnsId . pack('n5', 0x8180, 1, 0, 0, 0), $dnsId) &&
    !$dnsResponse->invoke(null, $dnsId . pack('n5', 0x0100, 1, 1, 0, 0), $dnsId),
    'Proxy health must reject SERVFAIL, empty answers and packets that are not DNS responses.');
$xray = ProxyRuntime::configuration($route, proxyNode($vless));
assertProxy($xray['adapter']['inbounds'][0]['listen'] === '127.0.0.1' &&
    $xray['adapter']['outbounds'][0]['protocol'] === 'vless' &&
    $xray['adapter']['outbounds'][0]['streamSettings']['sockopt']['domainStrategy'] === 'UseIP' &&
    $xray['adapter']['dns']['servers'] === [
        'https+local://1.1.1.1/dns-query', 'https+local://9.9.9.9/dns-query'
    ],
    'Xray runs behind a private SOCKS listener and bootstraps endpoint DNS with local-mode DoH.');
$reality = proxyNode('vless://' . $uuid .
    '@192.0.2.11:23576?type=tcp&encryption=none&flow=xtls-rprx-vision&sni=example.com&fp=chrome&security=reality&pbk=' .
    rtrim(strtr(base64_encode(str_repeat('k', 32)), '+/', '-_'), '=') . '&sid=01#Fixture');
$realityConfig = ProxyRuntime::configuration($route, $reality)['mihomo'];
assertProxy($realityConfig['proxies'][0]['flow'] === 'xtls-rprx-vision' &&
    $realityConfig['proxies'][0]['reality-opts']['short-id'] === '01' &&
    $realityConfig['proxies'][0]['servername'] === 'example.com', 'Preserve REALITY and XTLS Vision settings.');
$xrayReality = proxyNode('vless://' . $uuid . '@192.0.2.12:443?type=xhttp&security=reality' .
    '&sni=example.com&fp=chrome&pbk=' . rtrim(strtr(base64_encode(str_repeat('k', 32)), '+/', '-_'), '=') .
    '&sid=01&path=%2Fproxy#Xray REALITY');
$xrayRealityConfig = ProxyRuntime::configuration($route, $xrayReality)['adapter'];
assertProxy($xrayReality['core'] === 'xray' &&
    $xrayRealityConfig['outbounds'][0]['streamSettings']['security'] === 'reality' &&
    $xrayRealityConfig['outbounds'][0]['streamSettings']['realitySettings']['shortId'] === '01' &&
    $xrayRealityConfig['outbounds'][0]['streamSettings']['sockopt']['domainStrategy'] === 'UseIP',
    'XHTTP with REALITY uses Xray and preserves its verified server identity.');

$probeFailure = new ReflectionMethod(ProxyRuntime::class, 'probeFailure');
assertProxy(str_contains($probeFailure->invoke(null, CURLE_SSL_CACERT, 0), 'certificate') &&
    str_contains($probeFailure->invoke(null, CURLE_SSL_CONNECT_ERROR, 0), 'TLS handshake') &&
    str_contains($probeFailure->invoke(null, CURLE_RECV_ERROR, 0), 'ended') &&
    str_contains($probeFailure->invoke(null, CURLE_OK, 403), 'HTTP 403') &&
    str_contains($probeFailure->invoke(null, CURLE_OPERATION_TIMEDOUT, 0, 0.001), 'upstream') &&
    str_contains($probeFailure->invoke(null, CURLE_OPERATION_TIMEDOUT, 0, 0.001, 0.2), 'response timed out'),
    'Report PHP cURL failures without throwing an undefined-constant error.');
$targets = (new ReflectionClassConstant(ProxyRuntime::class, 'PROBE_TARGETS'))->getValue();
assertProxy(count($targets) === 3 && array_sum(array_column($targets, 1)) === 8000 &&
    count(array_unique(array_map(static fn (string $url): string => (string)parse_url($url, PHP_URL_HOST),
        array_keys($targets)))) === 3 && array_filter(array_keys($targets), static fn (string $url): bool =>
        str_contains($url, 'dns-query') || str_contains($url, '/resolve?')) === [],
    'Scheduled proxy tests require web reachability rather than counting a DNS-only endpoint as a pass.');

$hasListeners = new ReflectionMethod(ProxyRuntime::class, 'hasListeners');
$listeners = [47220 => [300, 'tcp4'], 47200 => [300, 'udp4'], 47240 => [301, 'tcp4']];
$socks = "root     mihomo    300   6  tcp4   127.0.0.1:47220       *:*";
$dns = "root     mihomo    300   7  udp4   127.0.0.1:47200       *:*";
$adapter = "root     xray      301   8  tcp4   127.0.0.1:47240       *:*";
assertProxy($hasListeners->invoke(null, implode("\n", [$socks, $dns, $adapter]), $listeners) &&
    !$hasListeners->invoke(null, implode("\n", [$socks, $adapter]), $listeners) &&
    !$hasListeners->invoke(null, implode("\n", [$socks, $dns, str_replace('301', '999', $adapter)]), $listeners) &&
    !$hasListeners->invoke(null, implode("\n", [$socks, $dns, $adapter, str_replace('301', '999', $adapter)]), $listeners) &&
    !$hasListeners->invoke(null, implode("\n", [$socks, $dns, str_replace('127.0.0.1', '*', $adapter)]), $listeners),
    'Proxy readiness needs all owned loopback listeners and rejects a missing or competing process.');
$singNode = proxyNode('{"outbounds":[{"tag":"example","type":"anytls","server":"192.0.2.2","server_port":443,"password":"fixture-pass","tls":{"enabled":true,"server_name":"example.com"}}]}');
$sing = ProxyRuntime::configuration($route, $singNode);
assertProxy($sing['adapter']['route']['final'] === 'selected' &&
    $sing['adapter']['route']['default_domain_resolver'] === 'bootstrap' &&
    $sing['adapter']['dns']['servers'][0]['type'] === 'tls' &&
    $sing['adapter']['dns']['servers'][0]['server'] === '1.1.1.1' &&
    $sing['adapter']['dns']['servers'][0]['tls']['server_name'] === 'cloudflare-dns.com' &&
    $sing['adapter']['dns']['servers'][1]['tls']['server_name'] === 'dns.quad9.net',
    'sing-box has one selected outbound and uses validated DoT for proxy endpoint resolution.');
$anytlsReality = proxyNode('anytls://fixture-pass@192.0.2.2:443?security=reality&sni=example.com&pbk=jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0&sid=0123456789abcdef#AnyTLS%20REALITY');
$anytlsRealityConfig = ProxyRuntime::configuration($route, $anytlsReality);
assertProxy($anytlsReality['core'] === 'sing-box' &&
    $anytlsReality['config']['tls']['enabled'] === true &&
    $anytlsReality['config']['tls']['reality']['enabled'] === true &&
    $anytlsReality['config']['tls']['reality']['public_key'] === 'jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0' &&
    $anytlsReality['config']['tls']['utls']['fingerprint'] === 'chrome' &&
    $anytlsRealityConfig['adapter']['outbounds'][0]['type'] === 'anytls',
    'AnyTLS REALITY share links use the sing-box native outbound and Reality TLS settings.');
rejectProxy('anytls://fixture-pass@192.0.2.2:443?security=reality&sni=example.com');
rejectProxy('anytls://fixture-pass@192.0.2.2:443?security=reality&sni=example.com&pbk=jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0&type=ws');
rejectProxy('anytls://fixture-pass@192.0.2.2:443?security=reality&pbk=jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0');
assertProxy($ssConfig['mihomo']['profile'] === ['store-selected' => false, 'store-fake-ip' => false],
    'One selected upstream and redir-host DNS do not need a persistent Mihomo routing cache.');

$nextRetry = new ReflectionMethod(ProxyRuntime::class, 'nextRetry');
$abandonedTun = new ReflectionMethod(ProxyRuntime::class, 'abandonedTun');
$emptyTun = "tun201: flags=8010<POINTOPOINT,MULTICAST> metric 0 mtu 1500\n\tgroups: tun\n";
assertProxy($abandonedTun->invoke(null, 'tun201', $emptyTun) &&
    !$abandonedTun->invoke(null, 'tun202', $emptyTun) &&
    !$abandonedTun->invoke(null, 'tun201', str_replace('POINTOPOINT', 'UP,POINTOPOINT', $emptyTun)) &&
    !$abandonedTun->invoke(null, 'tun201', $emptyTun . "\tinet 198.19.254.5 netmask 0xfffffffc\n") &&
    !$abandonedTun->invoke(null, 'tun201', $emptyTun . "\tOpened by PID 1234\n") &&
    !$abandonedTun->invoke(null, 'tun201', $emptyTun . "\tdescription: OtherService\n"),
    'Only an unaddressed, down, unowned TUN clone may be reclaimed.');
$waiting = new ReflectionMethod(ProxyRuntime::class, 'waitingToRetry');
$when = 1760000000;
$retry = [];
foreach ([60, 120, 240, 480, 900, 900] as $delay) {
    $retry = $nextRetry->invoke(null, $retry, 'same-route', $when);
    assertProxy($retry['retryAt'] === $when + $delay &&
        $waiting->invoke(null, $retry, 'same-route', $when) &&
        !$waiting->invoke(null, $retry, 'same-route', $when + $delay),
        'Background proxy restarts should back off to a bounded retry time.');
    $when += $delay;
}
assertProxy(!$waiting->invoke(null, $retry, 'different-route', $when - 1) &&
    !$waiting->invoke(null, $retry, 'same-route', $when - 901) &&
    $nextRetry->invoke(null, $retry, 'different-route', $when)['retryAt'] === $when + 60,
    'Replacing an exit or a backward clock jump clears stale retry timing.');

if (isset($argv[1])) {
    $dir = $argv[1];
    foreach (['ss' => $ssConfig['mihomo'], 'ssr' => ProxyRuntime::configuration($route, proxyNode($legacy))['mihomo'],
        'ssr-plain' => ProxyRuntime::configuration($route, proxyNode($plainSsr))['mihomo'],
        'ss-cfb' => ProxyRuntime::configuration($route, proxyNode($ssCfb))['mihomo'],
        'ss-rc4' => ProxyRuntime::configuration($route, proxyNode($ssRc4))['mihomo'],
        'vmess' => ProxyRuntime::configuration($route, proxyNode($vmess))['mihomo'],
        'ss2022' => ProxyRuntime::configuration($route, proxyNode($ss2022))['mihomo'], 'reality' => $realityConfig,
        'adapter-bridge' => $xray['mihomo'], 'nord-chicago' => $chicagoConfig, 'nord-tokyo' => $tokyoConfig,
        'tor' => $torConfig,
        'xray' => $xray['adapter'], 'xray-reality' => $xrayRealityConfig,
        'sing-box' => $sing['adapter'], 'anytls-reality' => $anytlsRealityConfig['adapter']] as $name => $config) {
        file_put_contents($dir . '/' . $name . '.json', json_encode($config, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
    }
}
echo "Proxy import, identity, and core configuration fixtures passed.\n";
