<?php

declare(strict_types=1);

use OPNsense\BlankVpn\DnsStatus;

require __DIR__ . '/../src/opnsense/mvc/app/library/OPNsense/BlankVpn/DnsStatus.php';

$queried = [];
$result = DnsStatus::probe(['9.9.9.9', '1.1.1.1', '1.1.1.1', 'invalid'],
    static function (string $server) use (&$queried): string {
        $queried[] = $server;
        return $server === '1.1.1.1'
            ? ';; ->>HEADER<<- opcode: QUERY, rcode: NOERROR' . "\n;; Query time: 21 msec\n" : '';
    },
    static fn (string $server): string => $server === '1.1.1.1' ? 'time=19.4 ms' : '');
if ($queried !== ['9.9.9.9', '1.1.1.1'] || $result['status'] !== 'fallback' ||
    $result['server'] !== '1.1.1.1' || $result['configured'] !== ['9.9.9.9', '1.1.1.1'] ||
    $result['dnsMs'] !== 21.0 || $result['pingMs'] !== 19.4) {
    throw new RuntimeException('DNS status must select a responsive fallback and report its lookup and ping.');
}

$failed = DnsStatus::probe(['9.9.9.9'], static fn (): string => 'rcode: SERVFAIL',
    static fn (): string => 'time=1 ms');
if ($failed['status'] !== 'unavailable' || $failed['pingMs'] !== null) {
    throw new RuntimeException('A DNS server that answers ICMP but fails lookups must show as unavailable.');
}

echo "DNS status checks passed.\n";
