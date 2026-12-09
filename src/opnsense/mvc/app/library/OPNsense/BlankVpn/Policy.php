<?php

namespace OPNsense\BlankVpn;

use OPNsense\Core\Backend;
use OPNsense\Core\Config;

final class Policy
{
    public const PRIORITY = 9000;
    public const TAILSCALE_DEVICE = 'tailscale0';
    public const TAILSCALE_V4 = '100.64.0.0/10';
    public const TAILSCALE_V6 = 'fd7a:115c:a1e0::/48';
    public const LOCAL_TABLE = 'blankvpn_local';
    public const COMBINED_LOCAL_TABLE = 'blankvpn_combined_local';
    public const STATE_DIR = '/var/db/blank-vpn';
    public const PROBE_IP = '1.1.1.1';
    public const PROBE_PORT = 443;
    public const PROBE_TARGETS = [
        self::PROBE_IP => ['host' => 'cloudflare-dns.com', 'path' => '/dns-query?name=cloudflare.com&type=A'],
        '8.8.8.8' => ['host' => 'dns.google', 'path' => '/resolve?name=google.com&type=A'],
    ];
    private const FAILURE = ['block', 'backup', 'wan'];
    private const LIVE_IPV6 = ['track6', 'idassoc6', 'dhcp6', 'slaac', 'linklocal'];

    public static function fields($node): array
    {
        return array_map('strval', $node->getNodeContent());
    }

    public static function settings(BlankVpn $model): array
    {
        $stored = self::fields($model->settings);
        $result = ['enabled' => ($stored['enabled'] ?? '0') === '1'];
        foreach (['interfaces', 'strictInterfaces', 'smartInterfaces', 'tailscaleInterfaces', 'localNetworks'] as $key) {
            $result[$key] = array_values(array_filter(explode(',', $stored[$key] ?? ''), 'strlen'));
        }
        $result['smartAssignedOnly'] = ($stored['smartAssignedOnly'] ?? '0') === '1';
        $result['devicePinsSaved'] = ($stored['devicePins'] ?? '') !== '';
        $pins = json_decode($stored['devicePins'] ?? '[]', true);
        $result['devicePins'] = is_array($pins) ? array_values(array_filter($pins, 'is_string')) : [];
        $result['coverage'] = ($stored['coverage'] ?? '') === 'network' ? 'network' : 'device';
        $mode = $stored['networkMode'] ?? 'disabled';
        $result['networkMode'] = self::validNetworkMode($mode) ? $mode : 'disabled';
        $result['networkProfile'] = $stored['networkProfile'] ?? '';
        $result['networkBackupProfile'] = $stored['networkBackupProfile'] ?? '';
        $killSwitch = $stored['networkKillSwitch'] ?? '';
        $result['networkKillSwitch'] = $killSwitch === '1' || ($killSwitch === '' && $result['networkMode'] !== 'multi');
        $defaultMode = $stored['defaultMode'] ?? 'disabled';
        $result['defaultMode'] = self::validNetworkMode($defaultMode) ? $defaultMode : 'disabled';
        $result['defaultProfile'] = $stored['defaultProfile'] ?? '';
        $result['defaultBackupProfile'] = $stored['defaultBackupProfile'] ?? '';
        $result['defaultKillSwitch'] = ($stored['defaultKillSwitch'] ?? '0') === '1';
        $tailnetMode = $stored['tailnetNetworkMode'] ?? 'disabled';
        $tailnetEnabled = $stored['tailnetEnabled'] ?? '';
        $legacyPeers = $tailnetEnabled === '' && $result['enabled'] && $result['coverage'] === 'device';
        $result['tailnetEnabled'] = $tailnetEnabled === '1' ||
            ($legacyPeers && array_filter(self::assignments($model), static fn (array $row): bool =>
                self::assignmentScope($row) === 'tailscale') !== []);
        $result['tailnetCoverage'] = ($stored['tailnetCoverage'] ?? '') === 'network' ? 'network' : 'device';
        $result['tailnetNetworkMode'] = self::validNetworkMode($tailnetMode) ? $tailnetMode : 'disabled';
        $result['tailnetNetworkProfile'] = $stored['tailnetNetworkProfile'] ?? '';
        $result['tailnetNetworkBackupProfile'] = $stored['tailnetNetworkBackupProfile'] ?? '';
        $tailnetKillSwitch = $stored['tailnetNetworkKillSwitch'] ?? '';
        $result['tailnetNetworkKillSwitch'] = $tailnetKillSwitch === '1' ||
            ($tailnetKillSwitch === '' && $result['tailnetNetworkMode'] !== 'multi');
        return $result;
    }

    public static function effectiveRouting(BlankVpn $model): array
    {
        $stored = self::settings($model);
        $rows = self::anyEnabled($stored) ? self::assignments($model, true) : [];
        $scopes = [];
        foreach (['local', 'tailscale'] as $scope) {
            $policy = self::scope($stored, $scope, $rows);
            if ($policy['enabled']) {
                $scopes[$scope] = $policy;
            }
        }
        $settings = ['enabled' => $scopes !== [], 'scopes' => $scopes] + $stored;
        foreach (['interfaces', 'smartInterfaces', 'strictInterfaces', 'deviceMultiInterfaces'] as $field) {
            $settings[$field] = array_merge(...array_column($scopes, $field));
        }
        return $settings;
    }

    public static function anyEnabled(array $settings): bool
    {
        return !empty($settings['enabled']) || !empty($settings['tailnetEnabled']);
    }

    public static function scopes(array $settings): array
    {
        return $settings['scopes'] ?? [$settings];
    }

    public static function assignmentScope(array $row): string
    {
        return ($row['kind'] ?? '') === 'tailnet' ? 'tailscale' : 'local';
    }

    public static function scopedAssignments(array $settings, array $rows): array
    {
        return array_filter($rows, static fn (array $row): bool =>
            in_array($row['interface'], $settings['interfaces'], true) &&
            (!isset($settings['scope']) || self::assignmentScope($row) === $settings['scope']));
    }

    public static function deviceAssignments(array $settings, array $rows): array
    {
        $active = [];
        foreach (self::scopes($settings) as $scope) {
            if ($scope['enabled'] && $scope['coverage'] === 'device') {
                $active += self::scopedAssignments($scope, $rows);
            }
        }
        return $active;
    }

    public static function scope(array $settings, string $scope, array $rows = []): array
    {
        $settings['scope'] = $scope;
        $transit = $settings['tailscaleInterfaces'];
        if ($scope === 'tailscale') {
            foreach (['enabled', 'coverage', 'networkMode', 'networkProfile', 'networkBackupProfile', 'networkKillSwitch'] as $field) {
                $settings[$field] = $settings['tailnet' . ucfirst($field)] ?? '';
            }
            $settings['interfaces'] = $transit;
            if (self::nativeTailnetConfigured() || ($settings['coverage'] === 'network' && $transit === []) ||
                in_array(self::TAILSCALE_DEVICE, array_column($rows, 'interface'), true)) {
                $settings['interfaces'][] = self::TAILSCALE_DEVICE;
            }
            $settings['localNetworks'] = [];
            $settings['strictInterfaces'] = [];
            $settings['smartInterfaces'] = [];
            $settings['smartAssignedOnly'] = true;
        } else {
            foreach (['interfaces', 'strictInterfaces', 'smartInterfaces'] as $field) {
                $settings[$field] = array_values(array_diff($settings[$field], $transit, [self::TAILSCALE_DEVICE]));
            }
        }
        $settings = self::routingSettings($settings);
        $deviceOnly = [];
        foreach ($settings['coverage'] === 'device' ? self::scopedAssignments($settings, $rows) : [] as $row) {
            $interface = $row['interface'];
            $mode = self::mode($row);
            if (self::usesMultiPath($mode) && in_array($interface, $settings['interfaces'], true) &&
                ($mode === 'full_multi' || !in_array($interface, $settings['strictInterfaces'], true)) &&
                !in_array($interface, $settings['smartInterfaces'], true)) {
                $deviceOnly[$interface] = true;
            }
        }
        $settings['deviceMultiInterfaces'] = array_keys($deviceOnly);
        $settings['smartInterfaces'] = [...$settings['smartInterfaces'], ...$settings['deviceMultiInterfaces']];
        if ($scope === 'local' && $settings['coverage'] === 'device' &&
            self::usesMultiPath($settings['defaultMode'] ?? 'disabled')) {
            $settings['defaultMultiInterfaces'] = $settings['interfaces'];
            $settings['smartInterfaces'] = array_values(array_unique([
                ...$settings['smartInterfaces'], ...$settings['interfaces']
            ]));
        } else {
            $settings['defaultMultiInterfaces'] = [];
        }
        return $settings;
    }

    public static function validNetworkMode(string $mode): bool
    {
        return in_array($mode, ['full', 'multi', 'full_multi', 'blocked', 'disabled'], true);
    }

    public static function routingSettings(array $settings): array
    {
        if (($settings['coverage'] ?? '') === 'network') {
            if (($settings['scope'] ?? '') !== 'tailscale') {
                $settings['interfaces'] = array_values(array_diff($settings['interfaces'], $settings['tailscaleInterfaces']));
            }
            $settings['smartInterfaces'] = self::usesMultiPath($settings['networkMode']) ? $settings['interfaces'] : [];
            $settings['strictInterfaces'] = [];
            $settings['smartAssignedOnly'] = false;
        }
        return $settings;
    }

    public static function profiles(BlankVpn $model): array
    {
        $profiles = [];
        foreach ($model->profiles->profile->iterateItems() as $id => $node) {
            $row = self::fields($node);
            $ownership = json_decode($row['ownership'], true);
            if (is_array($ownership)) {
                $profiles[$id] = ['id' => $id, 'name' => $row['name'], 'relay' => $row['relay']] + $ownership;
            }
        }
        return $profiles;
    }

    public static function routes(BlankVpn $model, bool $includeGroups = true): array
    {
        $routes = self::profiles($model) + NativeVpn::routes($model) + ProxyRuntime::routes($model);
        return $includeGroups ? $routes + RouteGroups::aliases($model, $routes, Firewall::health()) : $routes;
    }

    public static function assignments(BlankVpn $model, bool $activeOnly = false): array
    {
        $assignments = [];
        foreach ($model->assignments->assignment->iterateItems() as $id => $node) {
            $row = self::fields($node);
            if (!$activeOnly || !self::assignmentPaused($row)) {
                $assignments[$id] = ['id' => $id] + $row;
            }
        }
        return $assignments;
    }

    public static function assignmentPaused(array $row): bool
    {
        return ($row['kind'] ?? '') === 'tailnet' && ($row['paused'] ?? '') === '1';
    }

    public static function mode(array $assignment): string
    {
        return ($assignment['mode'] ?? '') ?: (($assignment['profile'] ?? '') !== '' ? 'full' : 'default');
    }

    public static function inheritsDefault(array $settings, array $assignment): bool
    {
        return ($settings['scope'] ?? '') === 'local' && ($settings['coverage'] ?? '') === 'device' &&
            ($settings['defaultMode'] ?? 'disabled') !== 'disabled' && self::mode($assignment) === 'default';
    }

    public static function usesBase(string $mode): bool
    {
        return in_array($mode, ['full', 'full_multi'], true);
    }

    public static function usesMultiPath(string $mode): bool
    {
        return in_array($mode, ['multi', 'full_multi'], true);
    }

    public static function combinedProfiles(array $settings, array $assignments): array
    {
        if ($settings['coverage'] === 'network') {
            if ($settings['networkMode'] !== 'full_multi' || $settings['networkProfile'] === '') {
                return [];
            }
            $protected = !empty($settings['networkKillSwitch']);
            $profiles = [$settings['networkProfile'] => [$protected]];
            if (($settings['networkBackupProfile'] ?? '') !== '') {
                $profiles[$settings['networkBackupProfile']] = [$protected];
            }
            return $profiles;
        }
        $profiles = [];
        if (($settings['scope'] ?? '') === 'local' && ($settings['defaultMode'] ?? '') === 'full_multi' &&
            ($settings['defaultProfile'] ?? '') !== '') {
            $protected = !empty($settings['defaultKillSwitch']);
            $profiles[$settings['defaultProfile']][(int)$protected] = $protected;
            if (($settings['defaultBackupProfile'] ?? '') !== '') {
                $profiles[$settings['defaultBackupProfile']][(int)$protected] = $protected;
            }
        }
        foreach ($assignments as $row) {
            if (!self::assignmentPaused($row) && self::mode($row) === 'full_multi' && $row['profile'] !== '' &&
                in_array($row['interface'], $settings['interfaces'], true)) {
                $protected = self::killSwitch($row);
                $profiles[$row['profile']][(int)$protected] = $protected;
            }
        }
        return array_map('array_values', $profiles);
    }

    public static function onDemand(array $assignment): bool
    {
        return in_array(self::mode($assignment), ['full', 'multi', 'full_multi'], true) &&
            !in_array($assignment['onDemand'] ?? '1', ['0', 0, false], true);
    }

    public static function bindsMac(array $assignment): bool
    {
        return ($assignment['kind'] ?? 'lan') !== 'tailnet' &&
            in_array($assignment['bindMac'] ?? '0', ['1', 1, true], true);
    }

    public static function networkBypassAssignments(array $settings, array $assignments): array
    {
        if (isset($settings['scopes'])) {
            return self::networkBypassAssignments($settings['scopes']['local'] ?? ['enabled' => false], $assignments);
        }
        if (empty($settings['enabled']) || ($settings['scope'] ?? '') === 'tailscale' ||
            ($settings['coverage'] ?? '') !== 'network' || !empty($settings['networkKillSwitch']) ||
            !in_array($settings['networkMode'] ?? '', ['full', 'multi', 'full_multi'], true)) {
            return [];
        }
        return array_filter($assignments, static function (array $row) use ($settings): bool {
            $interface = $row['interface'] ?? '';
            return in_array($row['kind'] ?? '', ['', 'lan'], true) &&
                in_array($row['networkBypass'] ?? '0', ['1', 1, true], true) &&
                self::interfaceId($interface) && in_array($interface, $settings['interfaces'] ?? [], true) &&
                !in_array($interface, $settings['tailscaleInterfaces'] ?? [], true);
        });
    }

    public static function networkBypassSources(array $settings, array $assignments, Diagnostics $diagnostics): array
    {
        $rows = self::networkBypassAssignments($settings, $assignments);
        if ($rows === []) {
            return [];
        }
        $state = self::macState();
        $claims = DeviceIdentity::combineClaims($state['observations'] ?? []);
        $reservations = DeviceIdentity::filterReservations($diagnostics->reservations(true), $claims, $rows);
        $bindings = DeviceIdentity::lanBindings($rows, DeviceIdentity::index($reservations, $rows));
        $scopes = [];
        foreach ($rows as $id => $row) {
            $ip = $bindings[$id] ?? null;
            if ($ip === null || $ip !== ($state['confirmed'][$id] ?? null)) {
                continue;
            }
            $sources = ['inet' => $ip];
            $ip6 = self::networkBypassIpv6($row);
            if ($ip6 !== null && $ip6 === ($state['networkBypassIpv6'][$id] ?? null)) {
                $sources['inet6'] = $ip6;
            }
            $scopes[$id] = ['interface' => $row['interface'], 'sources' => $sources];
        }
        return $scopes;
    }

    private static function networkBypassIpv6(array $row): ?string
    {
        $ip = $row['networkBypassIpv6'] ?? '';
        if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) ||
            inet_pton($ip) !== @inet_pton($row['ipv6'] ?? '') ||
            self::contains('fe80::/10', $ip) || self::contains('ff00::/8', $ip) ||
            self::contains('::ffff:0:0/96', $ip) || self::contains('::/127', $ip)) {
            return null;
        }
        return inet_ntop(inet_pton($ip)) ?: null;
    }

    public static function refreshMacConflicts(BlankVpn $model): void
    {
        $assignments = self::assignments($model, true);
        $settings = self::settings($model);
        $exceptions = self::networkBypassAssignments($settings, $assignments);
        $protectedRules = self::protectedLanAssignments($settings, $assignments);
        $rules = array_filter($assignments, self::bindsMac(...)) + $exceptions + $protectedRules;
        if ($rules === []) {
            return;
        }
        $diagnostics = new Diagnostics();
        $reservations = $diagnostics->reservations(true);
        $index = DeviceIdentity::index($reservations, $rules);
        $targets = DeviceIdentity::lanBindings($rules, $index);
        $confirmed = array_filter($targets, 'is_string');
        $addresses = array_fill_keys(array_values($confirmed), true);
        $rows = array_filter($reservations, static fn (array $row): bool => isset($addresses[$row['ip']]));
        $previous = self::macState();
        $protectedAddresses = [];
        foreach ($protectedRules as $id => $row) {
            if (isset($confirmed[$id])) {
                foreach (DeviceIdentity::macs($row) as $mac) {
                    $protectedAddresses[$row['interface'] . '/' . $mac] = $confirmed[$id];
                }
            }
        }
        $observations = $diagnostics->reservationClaims($rows, $previous['observations'] ?? [], $protectedAddresses);
        $ipv6Requests = [];
        foreach ($exceptions as $id => $row) {
            $ip6 = self::networkBypassIpv6($row);
            if ($ip6 !== null && isset($confirmed[$id])) {
                $ipv6Requests[$id] = ['interface' => $row['interface'], 'mac' => $row['mac'], 'ipv6' => $ip6];
            }
        }
        $networkBypassIpv6 = $ipv6Requests === [] ? [] : $diagnostics->confirmedNeighborIpv6Addresses($ipv6Requests);
        $state = compact('confirmed', 'observations', 'networkBypassIpv6');
        if ($state !== $previous) {
            self::writeState('mac-claims.json', json_encode($state, JSON_THROW_ON_ERROR));
        }
    }

    private static function macState(): array
    {
        $raw = @file_get_contents(self::STATE_DIR . '/mac-claims.json');
        $state = is_string($raw) ? json_decode($raw, true) : null;
        return is_array($state) ? $state : [];
    }

    public static function routingAssignments(array $assignments, Diagnostics $diagnostics): array
    {
        $boundRules = array_filter($assignments, static fn (array $row): bool =>
            self::bindsMac($row) || self::killSwitch($row));
        if ($boundRules === []) {
            return $assignments;
        }
        $state = self::macState();
        $claims = DeviceIdentity::combineClaims($state['observations'] ?? []);
        $reservations = DeviceIdentity::filterReservations($diagnostics->reservations(true), $claims, $boundRules);
        $bindings = DeviceIdentity::lanBindings($boundRules, DeviceIdentity::index($reservations, $boundRules));
        foreach ($bindings as $id => $ip) {
            $row = $assignments[$id];
            // MAC-bound rules must see the refresh before moving. Fixed-IP guards quarantine a
            // conflicting reservation instead of allowing the device's new IPv4 to escape.
            $expected = self::bindsMac($row) ? ($state['confirmed'][$id] ?? null) : ($row['ip'] ?? null);
            $assignments[$id]['ip'] = $ip === $expected ? ($ip ?? '') : '';
        }
        return $assignments;
    }

    public static function killSwitchIpv6Interfaces(array $settings, array $assignments): array
    {
        return array_values(array_unique(array_column(self::protectedLanAssignments($settings, $assignments, true), 'interface')));
    }

    public static function unboundKillSwitchInterfaces(array $settings, array $assignments, ?Diagnostics $diagnostics = null): array
    {
        $protected = self::protectedLanAssignments($settings, $assignments);
        $paired = array_filter($protected, static fn (array $row): bool => count(DeviceIdentity::macs($row)) === 2);
        $index = $diagnostics === null || $paired === [] ? [] :
            DeviceIdentity::index($diagnostics->reservations(true), $paired);
        $rows = array_filter($protected, static fn (array $row): bool =>
            !filter_var($row['ip'] ?? '', FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) ||
            ($diagnostics !== null && (count(DeviceIdentity::macs($row)) === 2
                ? DeviceIdentity::effective($row, $index) !== $row['ip']
                : !$diagnostics->hasReservation($row['interface'], $row['ip'], $row['mac']))));
        return array_values(array_unique(array_column($rows, 'interface')));
    }

    private static function protectedLanAssignments(array $settings, array $assignments, bool $includeBlocked = false): array
    {
        if (isset($settings['scopes'])) {
            return self::protectedLanAssignments($settings['scopes']['local'] ?? ['enabled' => false], $assignments, $includeBlocked);
        }
        if (empty($settings['enabled']) || ($settings['coverage'] ?? '') !== 'device') {
            return [];
        }
        return array_filter($assignments, static fn (array $row): bool =>
            ($row['kind'] ?? 'lan') !== 'tailnet' && !self::assignmentPaused($row) &&
            (self::killSwitch($row) || ($includeBlocked && self::mode($row) === 'blocked')) &&
            self::interfaceId($row['interface']) && in_array($row['interface'], $settings['interfaces'], true) &&
            !in_array($row['interface'], $settings['tailscaleInterfaces'] ?? [], true));
    }

    public static function killSwitch(array $assignment): bool
    {
        if (self::torrentMode($assignment)) {
            return true;
        }
        $mode = self::mode($assignment);
        if (!in_array($mode, ['full', 'multi', 'full_multi'], true)) {
            return false;
        }
        return match ($assignment['killSwitch'] ?? '') {
            '1' => true,
            '0' => false,
            default => self::usesBase($mode) && ($assignment['failure'] ?? 'block') === 'block'
        };
    }

    public static function torrentMode(array $assignment): bool
    {
        return self::mode($assignment) === 'full' && ($assignment['torrentMode'] ?? '0') === '1';
    }

    public static function tailnetAddress(string $address, bool $ipv6 = false): bool
    {
        return self::contains($ipv6 ? self::TAILSCALE_V6 : self::TAILSCALE_V4, $address);
    }

    public static function nativeTailnetConfigured(): bool
    {
        $config = Config::getInstance()->object()->OPNsense->tailscale->settings ?? null;
        return (string)($config->enabled ?? '') === '1' &&
            (string)($config->advertiseExitNode ?? '') === '1' &&
            (string)($config->disableSNAT ?? '') === '1';
    }

    public static function tailnetInterface(string $interface): bool
    {
        $candidate = self::availableInterfaces()[$interface] ?? [];
        return str_starts_with($interface, 'opt') && isset($candidate['device']) &&
            !preg_match('/^tailscale[0-9]*$/D', $candidate['device']);
    }

    public static function ipv6Address(string $value): string
    {
        if ($value === '') {
            return '';
        }
        if (!filter_var($value, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) ||
            self::contains('fe80::/10', $value) || self::contains('ff00::/8', $value) ||
            in_array($value, ['::', '::1'], true)) {
            throw new \DomainException('Enter a stable IPv6 unicast address for this device.');
        }
        return inet_ntop(inet_pton($value));
    }

    public static function availableInterfaces(): array
    {
        $interfaces = [];
        foreach (Config::getInstance()->object()->interfaces->children() as $id => $node) {
            $device = (string)$node->if;
            if (
                !self::interfaceId($id) || !isset($node->enable) ||
                !empty((string)$node->gateway) || !empty((string)$node->gatewayv6) ||
                !empty((string)$node->gateway_interface) || !preg_match('/^[a-z][a-z0-9_.:-]{0,31}$/iD', $device) ||
                preg_match('/^(wg|ovpn[cs]?|ipsec|enc|tun|tap|ppp|lo|tailscale)[0-9]/i', $device)
            ) {
                continue;
            }
            $interfaces[$id] = ['id' => $id, 'device' => $device, 'name' => (string)$node->descr ?: strtoupper($id)];
        }
        return $interfaces;
    }

    public static function interfaceId(string $interface): bool
    {
        return preg_match('/^(?:lan|opt[1-9][0-9]*)$/D', $interface) === 1;
    }

    public static function cidr(string $value, bool $localOnly = true): ?string
    {
        if (strlen($value) > 50) {
            return null;
        }
        $parts = explode('/', $value);
        $bytes = @inet_pton($parts[0]);
        if ($bytes === false || count($parts) !== 2 || !ctype_digit($parts[1])) {
            return null;
        }
        $length = strlen($bytes) * 8;
        $prefix = (int)$parts[1];
        if ($prefix < ($localOnly ? ($length === 32 ? 8 : 32) : 1) || $prefix > $length) {
            return null;
        }
        for ($i = 0; $i < strlen($bytes); $i++) {
            $bits = min(8, max(0, $prefix - $i * 8));
            $bytes[$i] = chr(ord($bytes[$i]) & ((0xff << (8 - $bits)) & 0xff));
        }
        return inet_ntop($bytes) . '/' . $prefix;
    }

    public static function contains(string $cidr, string $ip): bool
    {
        if (filter_var($ip, FILTER_VALIDATE_IP) === false || !str_contains($cidr, '/')) {
            return false;
        }
        [, $prefix] = explode('/', $cidr, 2);
        return self::cidr($ip . '/' . $prefix, false) === $cidr;
    }

    public static function segmentNetworks(array $interfaces): array
    {
        $networks = [];
        $config = Config::getInstance()->object();
        $runtime = null;
        foreach ($interfaces as $interface) {
            if ($interface === self::TAILSCALE_DEVICE) {
                array_push($networks, self::TAILSCALE_V4, self::TAILSCALE_V6);
                continue;
            }
            $node = $config->interfaces->{$interface};
            $name = (string)$node->descr ?: strtoupper($interface);
            $ipv4 = self::cidr((string)$node->ipaddr . '/' . (string)$node->subnet);
            if ($ipv4 === null || str_contains($ipv4, ':')) {
                throw new \DomainException($name . ' needs a Static IPv4 address on the router. Check Interfaces → Assignments.');
            }
            $networks[] = $ipv4;
            $ipv6 = (string)$node->ipaddrv6;
            if ($ipv6 === '' || $ipv6 === 'none') {
                continue;
            }
            if (in_array($ipv6, self::LIVE_IPV6, true)) {
                $runtime ??= self::runtimeInterfaces();
                $rows = $runtime[(string)$node->if]['ipv6'] ?? null;
                if (!is_array($rows)) {
                    throw new \DomainException('Blank VPN & Proxy could not read the current IPv6 addresses on ' . $name . '. Check that the interface is active and try again.');
                }
                array_push($networks, ...self::interfaceIpv6Networks($rows));
                continue;
            }
            $network = self::cidr($ipv6 . '/' . (string)$node->subnetv6);
            if ($network === null || !str_contains($network, ':')) {
                throw new \DomainException($name . ' has an unsupported IPv6 mode or invalid IPv6 prefix. Check Interfaces → Assignments.');
            }
            $networks[] = $network;
        }
        return array_values(array_unique($networks));
    }

    public static function routingSources(array $settings, array $interfaces): array
    {
        if (($settings['scope'] ?? '') === 'tailscale') {
            return $interfaces === [] ? [] : [self::TAILSCALE_V4, self::TAILSCALE_V6];
        }
        return self::segmentNetworks($interfaces);
    }

    private static function runtimeInterfaces(): array
    {
        $output = (new Backend())->configdRun('interface list ifconfig', false, 5);
        $interfaces = json_decode((string)$output, true);
        return is_array($interfaces) ? $interfaces : [];
    }

    private static function interfaceIpv6Networks(array $rows): array
    {
        $networks = [];
        foreach ($rows as $row) {
            if (!is_array($row)) {
                continue;
            }
            $ip = explode('%', (string)($row['ipaddr'] ?? ''), 2)[0];
            if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) ||
                self::contains('fe80::/10', $ip) || self::contains('ff00::/8', $ip) ||
                in_array($ip, ['::', '::1'], true)) {
                continue;
            }
            $network = self::cidr($ip . '/' . (string)($row['subnetbits'] ?? ''));
            if ($network !== null) {
                $networks[] = $network;
            }
        }
        return $networks;
    }

    public static function localNetworks(array $settings): array
    {
        $networks = ['127.0.0.0/8', '::1/128', 'fe80::/10', 'ff02::/16', '224.0.0.251/32', '255.255.255.255/32'];
        foreach ($settings['localNetworks'] as $network) {
            if (self::cidr($network) === $network) {
                $networks[] = $network;
            }
        }
        if (in_array(self::TAILSCALE_DEVICE, $settings['interfaces'] ?? [], true) ||
            (string)(Config::getInstance()->object()->OPNsense->tailscale->settings->enabled ?? '') === '1') {
            array_push($networks, self::TAILSCALE_V4, self::TAILSCALE_V6, '100.100.100.100/32');
        }
        $runtime = null;
        foreach (Config::getInstance()->object()->interfaces->children() as $id => $node) {
            if (!isset($node->enable)) {
                continue;
            }
            $local = self::interfaceId($id) && empty((string)$node->gateway) &&
                empty((string)$node->gatewayv6) && empty((string)$node->gateway_interface);
            if ($local && in_array((string)$node->ipaddrv6, self::LIVE_IPV6, true)) {
                $runtime ??= self::runtimeInterfaces();
                $rows = $runtime[(string)$node->if]['ipv6'] ?? [];
                if (is_array($rows)) {
                    array_push($networks, ...self::interfaceIpv6Networks($rows));
                }
            }
            foreach ([['ipaddr', 'subnet', 32], ['ipaddrv6', 'subnetv6', 128]] as [$address, $prefix, $max]) {
                $ip = (string)$node->{$address};
                if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
                    continue;
                }
                $networks[] = $ip . '/' . $max;
                if ($local) {
                    $subnet = self::cidr($ip . '/' . (string)$node->{$prefix});
                    if ($subnet !== null) {
                        $networks[] = $subnet;
                    }
                }
            }
        }
        return array_values(array_unique($networks));
    }

    public static function stateDirectory(): string
    {
        if (!is_dir(self::STATE_DIR) && !@mkdir(self::STATE_DIR, 0700) && !is_dir(self::STATE_DIR)) {
            throw new \RuntimeException('The Blank VPN & Proxy state directory is unavailable.');
        }
        if (is_link(self::STATE_DIR) || (fileperms(self::STATE_DIR) & 0077) !== 0) {
            throw new \RuntimeException('The Blank VPN & Proxy state directory permissions are unsafe.');
        }
        return self::STATE_DIR;
    }

    public static function writeState(string $name, string $contents): string
    {
        $path = self::stateDirectory() . '/' . $name;
        $temporary = tempnam(self::STATE_DIR, '.blankvpn-');
        if ($temporary === false) {
            throw new \RuntimeException('Blank VPN & Proxy could not create its state file.');
        }
        try {
            chmod($temporary, 0600);
            if (file_put_contents($temporary, $contents) !== strlen($contents) || !rename($temporary, $path)) {
                throw new \RuntimeException('Blank VPN & Proxy could not write its state file.');
            }
        } finally {
            if (is_file($temporary)) {
                unlink($temporary);
            }
        }
        return $path;
    }

    public static function failure(string $value): bool
    {
        return in_array($value, self::FAILURE, true);
    }

    public static function validMac(string $mac): bool
    {
        return preg_match('/^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/D', $mac) === 1;
    }

    public static function marker(string $type, string $id): string
    {
        return 'blankvpn_' . $type . '_' . substr(hash('sha256', $id), 0, 20);
    }
}
