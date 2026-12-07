<?php

declare(strict_types=1);

namespace OPNsense\BlankVpn;

use DomainException;
use RuntimeException;

/** Repository managed YouTube, TV and Music destination snapshot. */
final class YouTubeRules
{
    public const ID = 'b8d4493f-1cf5-486d-92c5-c365ea3c7b13';
    public const MARKER = '@blankvpn-youtube';
    public const NAME = 'Youtube + (TV & Music)';
    private const STATUS_FILE = 'youtube-rules-status.json';
    private const PREFIX = 'youtube-rules-';
    private const REPOSITORY = 'https://raw.githubusercontent.com/BlankNetworks/OPNSenseBlankVPN/main/data/youtube-rules/';
    private const BUNDLED = '/usr/local/share/blankvpn/youtube-rules/';

    public static function status(): array
    {
        $raw = @file_get_contents(Policy::STATE_DIR . '/' . self::STATUS_FILE, false, null, 0, 8192);
        $status = is_string($raw) ? json_decode($raw, true, 8) : null;
        $file = is_array($status) ? (string)($status['file'] ?? '') : '';
        $available = preg_match('/^youtube-rules-[a-f0-9]{24}\.json\.gz$/D', $file) === 1 &&
            is_file(Policy::STATE_DIR . '/' . $file);
        return $available ? ['available' => true] + $status : [
            'available' => false, 'domains' => 0, 'ipv4' => 0, 'ipv6' => 0,
            'error' => is_array($status) ? ($status['error'] ?? null) : null,
        ];
    }

    public static function digest(): string
    {
        return (string)(self::status()['sha256'] ?? 'unavailable');
    }

    public static function destinations(): array
    {
        $status = self::status();
        if (empty($status['available'])) {
            return [];
        }
        $path = Policy::STATE_DIR . '/' . $status['file'];
        if (is_link($path) || !is_file($path) || (fileperms($path) & 0077) !== 0) {
            throw new RuntimeException('The private YouTube rules have unsafe permissions. Refresh the rules.');
        }
        $compressed = @file_get_contents($path, false, null, 0, 4_194_305);
        $json = is_string($compressed) && strlen($compressed) <= 4_194_304 ? @gzdecode($compressed, 8_388_608) : false;
        if (!is_string($json) || !hash_equals((string)$status['sha256'], hash('sha256', $json))) {
            throw new RuntimeException('The YouTube rules failed their integrity check. Refresh the rules.');
        }
        $data = json_decode($json, true, 4);
        self::validateData($data, $status);
        return [...$data['domains'], ...$data['networks']];
    }

    public static function service(array $row): array
    {
        $status = self::status();
        return [
            'id' => self::ID, 'name' => self::NAME, 'profile' => $row['profile'] ?? '',
            'domains' => !empty($status['available']) && ($row['profile'] ?? '') !== '' ? self::destinations() : [],
            'scope' => 'both', 'managed' => true,
            'entryCount' => (int)($status['domains'] ?? 0) + (int)($status['ipv4'] ?? 0) + (int)($status['ipv6'] ?? 0),
        ];
    }

    public static function ensureList(BlankVpn $model): bool
    {
        $node = $model->services->service->getChild(self::ID);
        if ($node !== null) {
            if ((string)$node->domains !== self::MARKER) {
                throw new DomainException('A custom Multi-Path list uses the reserved YouTube identifier.');
            }
            return false;
        }
        // Keep the active destination when upgrading an existing YouTube preset.
        $profile = '';
        foreach ($model->services->service->iterateItems() as $id => $candidate) {
            $name = strtolower(trim((string)$candidate->name));
            if (in_array($name, ['youtube', strtolower(self::NAME)], true)) {
                $profile = (string)$candidate->profile;
                $model->services->service->del($id);
                break;
            }
        }
        $node = $model->services->service->add(self::ID);
        $node->name = self::NAME;
        $node->domains = self::MARKER;
        $node->profile = $profile;
        $node->scope = 'both';
        return true;
    }

    public static function installBundled(): array
    {
        if (!empty(self::status()['available'])) {
            return self::status();
        }
        return self::install(
            (string)@file_get_contents(self::BUNDLED . 'manifest.json'),
            (string)@file_get_contents(self::BUNDLED . 'current.json.gz')
        );
    }

    public static function update(?callable $validate = null): array
    {
        $manifest = self::fetch(self::REPOSITORY . 'manifest.json');
        $compressed = self::fetch(self::REPOSITORY . 'current.json.gz');
        return self::install($manifest, $compressed, $validate);
    }

    public static function restore(array $status): void
    {
        if (!empty($status['available']) && is_file(Policy::STATE_DIR . '/' . ($status['file'] ?? ''))) {
            Policy::writeState(self::STATUS_FILE, json_encode($status, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES));
        } else {
            @unlink(Policy::STATE_DIR . '/' . self::STATUS_FILE);
        }
    }

    private static function install(string $manifestBody, string $compressed, ?callable $validate = null): array
    {
        $manifest = json_decode($manifestBody, true, 8);
        if (!is_array($manifest) || ($manifest['format'] ?? null) !== 1 ||
            !isset($manifest['domains'], $manifest['ipv4'], $manifest['ipv6'], $manifest['bytes']) ||
            $manifest['domains'] < 8 || $manifest['ipv4'] < 1000 || $manifest['ipv6'] < 1000 ||
            $manifest['ipv4'] + $manifest['ipv6'] > 100_000 || $manifest['bytes'] > 4_194_304 ||
            strlen($compressed) !== $manifest['bytes'] ||
            !preg_match('/^[a-f0-9]{64}$/D', (string)($manifest['sha256'] ?? '')) ||
            !preg_match('/^[a-f0-9]{64}$/D', (string)($manifest['artifactSha256'] ?? '')) ||
            !hash_equals($manifest['artifactSha256'], hash('sha256', $compressed))) {
            throw new RuntimeException('The repository YouTube snapshot has invalid metadata or checksum.');
        }
        $json = @gzdecode($compressed, 8_388_608);
        if (!is_string($json) || !hash_equals($manifest['sha256'], hash('sha256', $json))) {
            throw new RuntimeException('The repository YouTube snapshot failed its integrity check.');
        }
        $data = json_decode($json, true, 4);
        self::validateData($data, $manifest);
        if ($validate !== null) {
            $validate([...$data['domains'], ...$data['networks']]);
        }
        $file = self::PREFIX . substr($manifest['sha256'], 0, 24) . '.json.gz';
        Policy::writeState($file, $compressed);
        $status = $manifest + ['available' => true, 'file' => $file, 'error' => null];
        $status['available'] = true;
        $status['file'] = $file;
        $status['error'] = null;
        Policy::writeState(self::STATUS_FILE, json_encode($status, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES));
        return $status;
    }

    private static function validateData(mixed $data, array $manifest): void
    {
        if (!is_array($data) || !is_array($data['domains'] ?? null) || !is_array($data['networks'] ?? null) ||
            count($data['domains']) !== $manifest['domains'] ||
            count($data['networks']) !== $manifest['ipv4'] + $manifest['ipv6']) {
            throw new RuntimeException('The YouTube snapshot entry counts do not match.');
        }
        foreach ($data['domains'] as $domain) {
            if (!is_string($domain) || !in_array($domain, ['youtube.com', 'youtu.be', 'youtube-nocookie.com',
                'googlevideo.com', 'ytimg.com', 'youtubei.googleapis.com', 'youtube.googleapis.com', 'yt3.ggpht.com'], true)) {
                throw new RuntimeException('The YouTube snapshot contains an unexpected domain.');
            }
        }
        $v4 = $v6 = 0;
        foreach ($data['networks'] as $network) {
            if (!is_string($network) || Policy::cidr($network, false) !== $network) {
                throw new RuntimeException('The YouTube snapshot contains an invalid network.');
            }
            str_contains($network, ':') ? $v6++ : $v4++;
        }
        if ($v4 !== $manifest['ipv4'] || $v6 !== $manifest['ipv6']) {
            throw new RuntimeException('The YouTube snapshot IP family counts do not match.');
        }
    }

    private static function fetch(string $url): string
    {
        $curl = curl_init($url);
        if ($curl === false) {
            throw new RuntimeException('Could not start the YouTube rules download.');
        }
        $body = '';
        curl_setopt_array($curl, [
            CURLOPT_RETURNTRANSFER => false, CURLOPT_PROTOCOLS_STR => 'https', CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_PROXY => '', CURLOPT_SSL_VERIFYPEER => true, CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_CONNECTTIMEOUT => 4, CURLOPT_TIMEOUT => 15,
            CURLOPT_WRITEFUNCTION => static function ($handle, string $chunk) use (&$body): int {
                if (strlen($body) + strlen($chunk) > 4_194_304) return 0;
                $body .= $chunk;
                return strlen($chunk);
            },
        ]);
        $ok = curl_exec($curl);
        $code = (int)curl_getinfo($curl, CURLINFO_RESPONSE_CODE);
        curl_close($curl);
        if ($ok !== true || $code !== 200 || $body === '') {
            throw new RuntimeException('The YouTube rules repository did not respond successfully (HTTP ' . $code . ').');
        }
        return $body;
    }
}
