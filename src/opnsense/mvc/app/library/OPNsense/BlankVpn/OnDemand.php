<?php

declare(strict_types=1);

namespace OPNsense\BlankVpn;

final class OnDemand
{
    public static function exits(BlankVpn $model): array
    {
        $settings = Policy::effectiveRouting($model);
        $assignments = Policy::assignments($model, true);
        $services = SmartRouting::forwardServices($settings, SmartRouting::services($model));
        return RouteGroups::activeIds($model, array_keys(self::selectExits($settings, $assignments, $services)));
    }

    public static function selectExits(array $settings, array $assignments, array $activeServices): array
    {
        if (!$settings['enabled']) {
            return [];
        }
        $always = array_fill_keys(array_column($activeServices, 'profile'), true);
        $onDemand = [];
        foreach (Policy::scopes($settings) as $scope) {
            if ($scope['coverage'] === 'network' && Policy::usesBase($scope['networkMode'] ?? '')) {
                $always[$scope['networkProfile']] = true;
                if (($scope['networkBackupProfile'] ?? '') !== '') {
                    $always[$scope['networkBackupProfile']] = true;
                }
            }
            if (($scope['scope'] ?? '') === 'local' && $scope['coverage'] === 'device' &&
                Policy::usesBase($scope['defaultMode'] ?? '')) {
                $always[$scope['defaultProfile']] = true;
                if (($scope['defaultBackupProfile'] ?? '') !== '') {
                    $always[$scope['defaultBackupProfile']] = true;
                }
            }
        }
        foreach (Policy::deviceAssignments($settings, $assignments) as $row) {
            $profile = $row['profile'] ?? '';
            if ($profile === '' || !Policy::usesBase(Policy::mode($row)) ||
                !in_array($row['interface'], $settings['interfaces'], true)) {
                continue;
            }
            if (Policy::mode($row) === 'full' && Policy::assignmentScope($row) === 'local' &&
                $row['interface'] !== Policy::TAILSCALE_DEVICE && Policy::onDemand($row) &&
                Policy::killSwitch($row) && ($row['failure'] ?? 'block') === 'block') {
                $onDemand[$profile] = true;
            } else {
                $always[$profile] = true;
            }
            if (($row['failure'] ?? '') === 'backup' && ($row['backup'] ?? '') !== '') {
                $always[$row['backup']] = true;
            }
        }
        return array_diff_key($onDemand, $always);
    }

    public static function reconcileWireGuard(BlankVpn $model, array $onDemand, ?array $runtime = null): bool
    {
        $profiles = Policy::profiles($model);
        if ($profiles === []) {
            return true;
        }
        $runtime ??= self::wireGuardRuntime();
        if ($runtime === null) {
            return false;
        }
        ['keys' => $keys, 'peers' => $peers] = $runtime;
        $complete = true;
        foreach ($profiles as $id => $profile) {
            $interface = $profile['interface'] ?? '';
            $peer = $profile['peerKey'] ?? '';
            if (!preg_match('/\Awg[0-9]+\z/', $interface) || !self::validKey($peer) ||
                ($keys[$interface] ?? null) !== ($profile['identityKey'] ?? '') || !isset($peers[$interface][$peer]) ||
                count($peers[$interface]) !== 1 || !empty($profile['disabled'])) {
                continue;
            }
            $current = $peers[$interface][$peer];
            if (!preg_match('/\A(?:off|[0-9]{1,5})\z/', $current)) {
                continue;
            }
            $keepalive = self::keepalive($profile, isset($onDemand[$id]));
            if ($keepalive === (int)$current || $keepalive < 0 || $keepalive > 65535 || !WireGuard::check($profile)['ok']) {
                continue;
            }
            try {
                Resolver::command(['/usr/bin/wg', 'set', $interface, 'peer', $peer, 'persistent-keepalive', (string)$keepalive]);
            } catch (\RuntimeException) {
                syslog(LOG_WARNING, 'Blank VPN could not reconcile a managed WireGuard peer’s keepalive setting.');
                $complete = false;
            }
        }
        return $complete;
    }

    public static function wireGuardRuntime(): ?array
    {
        // A failed kernel query is distinct from a successful empty inventory.
        try {
            $keys = self::records(Resolver::command(['/usr/bin/wg', 'show', 'all', 'public-key']), 2);
            $peers = self::records(Resolver::command(['/usr/bin/wg', 'show', 'all', 'persistent-keepalive']), 3);
            $allowed = self::records(Resolver::command(['/usr/bin/wg', 'show', 'all', 'allowed-ips']), 3);
            return ['keys' => $keys, 'peers' => $peers, 'allowed' => $allowed];
        } catch (\RuntimeException) {
            return null;
        }
    }

    public static function keepalive(array $profile, bool $idle): int
    {
        return $idle ? 0 : ((int)($profile['keepalive'] ?? 0) ?: 25);
    }

    private static function records(string $output, int $fields): array
    {
        $records = [];
        foreach (explode("\n", trim($output)) as $line) {
            if ($line === '') {
                continue;
            }
            $row = explode("\t", $line);
            if (count($row) !== $fields || in_array('', $row, true)) {
                throw new \RuntimeException('WireGuard returned an incomplete runtime record.');
            }
            if ($fields === 2) {
                $records[$row[0]] = $row[1];
            } else {
                $records[$row[0]][$row[1]] = $row[2];
            }
        }
        return $records;
    }

    private static function validKey(string $key): bool
    {
        $bytes = strlen($key) === 44 ? base64_decode($key, true) : false;
        return $bytes !== false && strlen($bytes) === 32 && $bytes !== str_repeat("\0", 32) && base64_encode($bytes) === $key;
    }
}
