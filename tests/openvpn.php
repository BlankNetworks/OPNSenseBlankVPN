<?php

declare(strict_types=1);

use OPNsense\BlankVpn\OpenVpnConfig;

require __DIR__ . '/../src/opnsense/mvc/app/library/OPNsense/BlankVpn/Policy.php';
require __DIR__ . '/../src/opnsense/mvc/app/library/OPNsense/BlankVpn/OpenVpnConfig.php';

function checkOpenVpn(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
}

function rejectedOpenVpn(callable $work, string $message): void
{
    try {
        $work();
    } catch (DomainException $error) {
        checkOpenVpn(str_contains($error->getMessage(), $message), 'Wrong OpenVPN rejection: ' . $error->getMessage());
        return;
    }
    throw new RuntimeException('Accepted invalid OpenVPN profile: ' . $message);
}

$private = openssl_pkey_new(['private_key_bits' => 2048]);
$request = openssl_csr_new(['commonName' => 'Blank VPN fixture'], $private);
$certificate = openssl_csr_sign($request, null, $private, 1);
openssl_x509_export($certificate, $pem);
$base = "client\ndev tun\nproto udp\nremote vpn.example.net 1194\nremote-cert-tls server\nauth-user-pass\n" .
    "<ca>\n{$pem}</ca>\n<tls-crypt>\n# 2048 bit OpenVPN static key\n-----BEGIN OpenVPN Static key V1-----\n" .
    str_repeat('0123456789abcdef', 8) . "\n-----END OpenVPN Static key V1-----\n</tls-crypt>\n";
$parsed = OpenVpnConfig::parse($base, ['username' => 'router-user', 'password' => 'router-secret', 'dns' => '10.8.0.1']);
checkOpenVpn($parsed['host'] === 'vpn.example.net' && $parsed['port'] === 1194 && $parsed['proto'] === 'udp4' &&
    $parsed['tlsMode'] === 'crypt' && $parsed['dns'] === '10.8.0.1' &&
    $parsed['keepaliveInterval'] === 10 && $parsed['keepaliveTimeout'] === 60,
    'Import an embedded OpenVPN client profile with persistent keepalive.');
// Generated placeholders exercise IVPN's Account ID and nonempty-password fields.
$ivpnAccount = 'i-' . implode('-', ['ABCD', 'EFGH', 'IJKL']);
$ivpnPassword = str_repeat('x', 8);
$ivpn = OpenVpnConfig::parse(str_replace('remote-cert-tls server', "persist-remote-ip\n--remote-cert-tls server", $base),
    ['username' => $ivpnAccount, 'password' => $ivpnPassword], 'ivpn');
checkOpenVpn($ivpn['dns'] === '10.0.254.1' && $ivpn['username'] === $ivpnAccount,
    'IVPN OpenVPN upload accepts its client directives and uses the provider DNS default.');
$ivpnDns = OpenVpnConfig::parse(str_replace('auth-user-pass', "auth-user-pass\ndhcp-option DNS 10.0.254.9", $base),
    ['username' => $ivpnAccount, 'password' => $ivpnPassword], 'ivpn');
checkOpenVpn($ivpnDns['dns'] === '10.0.254.9', 'The profile DNS takes precedence over the IVPN default.');
checkOpenVpn(OpenVpnConfig::providerDefaults('ivpn', ['dns' => '10.0.254.2'])['dns'] === '10.0.254.2',
    'An IVPN DNS override remains user controlled.');
$fallback = OpenVpnConfig::parse(str_replace('remote-cert-tls server', "remote vpn2.example.net 443\nremote-cert-tls server", $base),
    ['username' => 'router-user', 'password' => 'router-secret', 'dns' => '10.8.0.1', 'port' => '8443']);
checkOpenVpn($fallback['remoteList'] === 'vpn.example.net:8443,vpn2.example.net:8443',
    'Preserve fallback remotes and apply a port override to each.');
$manual = OpenVpnConfig::manual(['host' => 'vpn.example.net', 'port' => '443', 'proto' => 'tcp4', 'dns' => '10.8.0.1',
    'ca' => $pem, 'username' => 'router-user', 'password' => 'router-secret']);
checkOpenVpn($manual['proto'] === 'tcp4' && $manual['port'] === 443, 'Validate a manual OpenVPN TCP client.');
rejectedOpenVpn(fn () => OpenVpnConfig::parse(str_replace('remote-cert-tls server', 'remote-cert-tls client', $base),
    ['username' => 'u', 'password' => 'p', 'dns' => '10.8.0.1']), 'verify the server');
rejectedOpenVpn(fn () => OpenVpnConfig::parse($base . "up /tmp/run-me\n",
    ['username' => 'u', 'password' => 'p', 'dns' => '10.8.0.1']), 'Unsupported OpenVPN directive');
rejectedOpenVpn(fn () => OpenVpnConfig::parse($base,
    ['username' => 'u', 'password' => 'p', 'dns' => '127.0.0.1']), 'IPv4 DNS resolver');
rejectedOpenVpn(fn () => OpenVpnConfig::manual(['host' => 'vpn.example.net', 'port' => '1194', 'proto' => 'udp4',
    'dns' => '10.8.0.1', 'ca' => $pem, 'username' => 'u']), 'both OpenVPN username');

echo "OpenVPN configuration fixture passed.\n";
