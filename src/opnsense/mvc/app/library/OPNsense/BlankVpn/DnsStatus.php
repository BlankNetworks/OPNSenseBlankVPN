<?php

declare(strict_types=1);

namespace OPNsense\BlankVpn;

final class DnsStatus
{
    public static function probe(array $configured, ?callable $lookup = null, ?callable $ping = null): array
    {
        $servers = [];
        foreach ($configured as $value) {
            $address = trim((string)$value);
            if (filter_var($address, FILTER_VALIDATE_IP) && !in_array($address, $servers, true)) {
                $servers[] = $address;
            }
            if (count($servers) === 8) {
                break;
            }
        }
        if ($servers === []) {
            return ['status' => 'unconfigured', 'server' => '', 'configured' => [],
                'dnsMs' => null, 'pingMs' => null];
        }

        $lookup ??= static fn (string $address): string => Resolver::command(
            ['/bin/timeout', '2', '/usr/bin/drill', '@' . $address, 'example.com', 'A'], false);
        $ping ??= static fn (string $address): string => Resolver::command(
            ['/sbin/ping', '-n', '-c', '1', '-W', '1000', '-t', '2', $address], false);

        foreach ($servers as $index => $address) {
            $started = microtime(true);
            $answer = $lookup($address);
            if (!preg_match('/\brcode:\s*(?:NOERROR|NXDOMAIN)\b/', $answer)) {
                continue;
            }
            $elapsed = round((microtime(true) - $started) * 1000, 1);
            $dnsMs = preg_match('/\bQuery time:\s*([0-9]+)\s*msec\b/', $answer, $matches)
                ? (float)$matches[1] : $elapsed;
            $reply = $ping($address);
            $pingMs = preg_match('/\btime[=<]([0-9]+(?:[.,][0-9]+)?) ms\b/', $reply, $matches)
                ? (float)str_replace(',', '.', $matches[1]) : null;
            return ['status' => $index === 0 ? 'primary' : 'fallback', 'server' => $address,
                'configured' => $servers, 'dnsMs' => $dnsMs, 'pingMs' => $pingMs];
        }
        return ['status' => 'unavailable', 'server' => '', 'configured' => $servers,
            'dnsMs' => null, 'pingMs' => null];
    }
}
