<?php

declare(strict_types=1);

namespace OPNsense\BlankVpn;

use RuntimeException;

/** Verified repository updates for the small built-in Apple and Google lists. */
final class RepositoryRules
{
    private const BASE = 'https://raw.githubusercontent.com/BlankNetworks/OPNSenseBlankVPN/main/data/';

    public static function destinations(string $kind, array $bundled): array
    {
        $status = self::saved($kind);
        if ($status === null) return $bundled;
        $path = Policy::STATE_DIR . '/' . $status['file'];
        if (is_link($path) || !is_file($path) || (fileperms($path) & 0077) !== 0) {
            throw new RuntimeException('The saved ' . $kind . ' rules have unsafe permissions.');
        }
        $text = @file_get_contents($path, false, null, 0, 262145);
        if (!is_string($text) || strlen($text) !== $status['bytes'] ||
            !hash_equals($status['sha256'], hash('sha256', $text))) {
            throw new RuntimeException('The saved ' . $kind . ' rules failed their integrity check.');
        }
        return self::parse($text, $status);
    }

    public static function status(string $kind, array $bundled): array
    {
        $entries = self::destinations($kind, $bundled);
        $counts = self::counts($entries);
        $saved = self::saved($kind);
        return ['available' => true, ...$counts,
            'sha256' => $saved['sha256'] ?? hash('sha256', implode("\n", $bundled)),
            'updated' => $saved['updated'] ?? null,
            'source' => $saved === null ? 'bundled' : 'repository'];
    }

    public static function update(string $kind, int $minimum, ?callable $validate = null): array
    {
        if (!in_array($kind, ['apple', 'google'], true)) {
            throw new RuntimeException('Choose a supported built-in list.');
        }
        $base = self::BASE . $kind . '-rules/';
        $manifest = json_decode(self::fetch($base . 'manifest.json'), true, 8);
        $text = self::fetch($base . 'rules.txt');
        if (!is_array($manifest) || ($manifest['format'] ?? null) !== 1 ||
            ($manifest['kind'] ?? '') !== $kind || !is_int($manifest['bytes'] ?? null) ||
            $manifest['bytes'] !== strlen($text) || $manifest['bytes'] > 262144 ||
            !preg_match('/^[a-f0-9]{64}$/D', (string)($manifest['sha256'] ?? '')) ||
            !hash_equals($manifest['sha256'], hash('sha256', $text))) {
            throw new RuntimeException('The repository ' . $kind . ' rules have invalid metadata or checksum.');
        }
        $entries = self::parse($text, $manifest);
        if (count($entries) < $minimum) {
            throw new RuntimeException('The repository ' . $kind . ' rules are incomplete.');
        }
        if ($validate !== null) $validate($entries);
        $file = $kind . '-rules-' . substr($manifest['sha256'], 0, 24) . '.txt';
        Policy::writeState($file, $text);
        $saved = $manifest + ['file' => $file, 'updated' => time()];
        $saved['file'] = $file;
        $saved['updated'] = time();
        Policy::writeState(self::statusFile($kind), json_encode($saved, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES));
        return ['available' => true, ...self::counts($entries), 'sha256' => $manifest['sha256'],
            'updated' => $saved['updated'], 'source' => 'repository'];
    }

    public static function restore(string $kind, ?array $status): void
    {
        if ($status !== null) {
            Policy::writeState(self::statusFile($kind), json_encode($status, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES));
        } else {
            @unlink(Policy::STATE_DIR . '/' . self::statusFile($kind));
        }
    }

    public static function saved(string $kind): ?array
    {
        $raw = @file_get_contents(Policy::STATE_DIR . '/' . self::statusFile($kind), false, null, 0, 8192);
        if (!is_string($raw)) return null;
        $status = json_decode($raw, true, 8);
        if (!is_array($status) || ($status['format'] ?? null) !== 1 ||
            ($status['kind'] ?? '') !== $kind ||
            !preg_match('/^' . $kind . '-rules-[a-f0-9]{24}\.txt$/D', (string)($status['file'] ?? '')) ||
            !preg_match('/^[a-f0-9]{64}$/D', (string)($status['sha256'] ?? '')) ||
            !is_int($status['bytes'] ?? null) || $status['bytes'] > 262144) {
            throw new RuntimeException('The saved ' . $kind . ' rules metadata is invalid.');
        }
        return $status;
    }

    private static function statusFile(string $kind): string
    {
        return $kind . '-rules-status.json';
    }

    private static function parse(string $text, array $manifest): array
    {
        $lines = explode("\n", rtrim($text, "\n"));
        $entries = SmartRouting::destinations($text);
        if ($lines !== $entries || count($entries) !== ($manifest['entries'] ?? null) ||
            self::counts($entries) !== [
                'domains' => $manifest['domains'] ?? null,
                'ipv4' => $manifest['ipv4'] ?? null,
                'ipv6' => $manifest['ipv6'] ?? null,
            ]) {
            throw new RuntimeException('The repository built-in rules contain invalid or duplicate entries.');
        }
        return $entries;
    }

    private static function counts(array $entries): array
    {
        $counts = ['domains' => 0, 'ipv4' => 0, 'ipv6' => 0];
        foreach ($entries as $entry) {
            $counts[str_contains($entry, '/') ? (str_contains($entry, ':') ? 'ipv6' : 'ipv4') : 'domains']++;
        }
        return $counts;
    }

    private static function fetch(string $url): string
    {
        $curl = curl_init($url);
        if ($curl === false) throw new RuntimeException('Could not start the built-in rules download.');
        $body = '';
        curl_setopt_array($curl, [
            CURLOPT_RETURNTRANSFER => false, CURLOPT_PROTOCOLS_STR => 'https', CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_PROXY => '', CURLOPT_SSL_VERIFYPEER => true, CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_CONNECTTIMEOUT => 4, CURLOPT_TIMEOUT => 15,
            CURLOPT_WRITEFUNCTION => static function ($handle, string $chunk) use (&$body): int {
                if (strlen($body) + strlen($chunk) > 262144) return 0;
                $body .= $chunk;
                return strlen($chunk);
            },
        ]);
        $ok = curl_exec($curl);
        $code = (int)curl_getinfo($curl, CURLINFO_RESPONSE_CODE);
        curl_close($curl);
        if ($ok !== true || $code !== 200 || $body === '') {
            throw new RuntimeException('The built-in rules repository did not respond successfully (HTTP ' . $code . ').');
        }
        return $body;
    }
}
