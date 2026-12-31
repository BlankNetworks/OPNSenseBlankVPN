<?php

declare(strict_types=1);

namespace OPNsense\BlankVpn;

use DomainException;
use OPNsense\Core\Backend;

final class ListOverlap extends DomainException
{
    public function __construct(public readonly array $details)
    {
        parent::__construct('A Multi-Path entry overlaps another routed list. Open Details to see the conflict.');
    }
}

final class SmartRouting
{
    public const BYPASS = 'bypass';
    public const PORT = Resolver::LOCAL_PORT + 6;
    public const MAX_SERVICES = 20;
    public const MAX_CUSTOM_SERVICES = 16;
    public const MAX_DOMAINS = 50000;
    public const MAX_DOMAIN_BYTES = 8388608;
    public const MAX_TOTAL_DESTINATIONS = 250000;
    public const MAX_TOTAL_BYTES = 33554432;
    private const INLINE_BYTES = 131072;
    private const MAX_COMPRESSED_BYTES = self::MAX_DOMAIN_BYTES + 65536;
    private const FILE_PREFIX = 'custom-list-';
    private const FILE_MARKER = '@custom-list:';
    public const TABLE_MAX_AGE = 86400;
    private const MAX_ADDRESS_TEST_BATCH = 128;
    private const ORPHAN_CANDIDATES = 'learned-table-orphans.json';
    private const MAX_ORPHAN_PRUNE_BATCH = 128;
    private const LEARNED_CACHE = 'learned-addresses.json';
    private const LEARNED_BOOT = 'learned-addresses-boot.json';
    private const MAX_CACHED_ADDRESSES = 8192;
    private const MAX_CACHED_PER_TABLE = 4096;
    private const MAX_CACHE_BYTES = 262144;
    public const PRESETS = [
        'Hulu' => ['hulu.com', 'hulustream.com', 'huluim.com'],
        'WhatsApp' => ['whatsapp.com', 'whatsapp.net', 'wa.me']
    ];

    public static function services(BlankVpn $model): array
    {
        $services = [];
        foreach ($model->services->service->iterateItems() as $id => $node) {
            $row = Policy::fields($node);
            if ($id === ChinaRules::ID && ($row['domains'] ?? '') === ChinaRules::MARKER) {
                $services[$id] = self::withManagedEdits(ChinaRules::service($row), $row);
                continue;
            }
            if ($id === YouTubeRules::ID && ($row['domains'] ?? '') === YouTubeRules::MARKER) {
                $services[$id] = self::withManagedEdits(YouTubeRules::service($row), $row);
                continue;
            }
            if ($id === AppleRules::ID && ($row['domains'] ?? '') === AppleRules::MARKER) {
                $services[$id] = self::withManagedEdits(AppleRules::service($row), $row);
                continue;
            }
            if ($id === GoogleRules::ID && ($row['domains'] ?? '') === GoogleRules::MARKER) {
                $services[$id] = self::withManagedEdits(GoogleRules::service($row), $row);
                continue;
            }
            $services[$id] = [
                'id' => $id, 'name' => $row['name'], 'profile' => $row['profile'] ?? '',
                'domains' => self::storedDestinations($row['domains']), 'scope' => 'both',
                'stored' => str_starts_with($row['domains'], self::FILE_MARKER)
            ];
        }
        if (!isset($services[ChinaRules::ID])) {
            // A reserved ID keeps the built-in feed independent from user lists.
            $services[ChinaRules::ID] = ChinaRules::service(['profile' => '', 'scope' => 'both']);
        }
        if (!isset($services[YouTubeRules::ID])) {
            $services[YouTubeRules::ID] = YouTubeRules::service(['profile' => '', 'scope' => 'both']);
        }
        if (!isset($services[AppleRules::ID])) {
            $services[AppleRules::ID] = AppleRules::service(['profile' => '', 'scope' => 'both']);
        }
        if (!isset($services[GoogleRules::ID])) {
            $services[GoogleRules::ID] = GoogleRules::service(['profile' => '', 'scope' => 'both']);
        }
        return $services;
    }

    public static function boundServices(array $services): array
    {
        return array_filter($services, static fn (array $service): bool => ($service['profile'] ?? '') !== '');
    }

    public static function forScope(array $services, string $scope): array
    {
        // Multi-Path lists apply to every configured Local and Tailscale Multi-Path source.
        return $services;
    }

    public static function normalizeScopes(BlankVpn $model): bool
    {
        $changed = false;
        foreach ($model->services->service->iterateItems() as $node) {
            if ((string)$node->scope !== 'both') {
                $node->scope = 'both';
                $changed = true;
            }
        }
        return $changed;
    }

    public static function usesBypass(array $settings): bool
    {
        return !empty($settings['enabled']) && !empty($settings['interfaces']) &&
            (($settings['coverage'] ?? '') !== 'network' ||
                in_array($settings['networkMode'] ?? '', ['full', 'full_multi', 'multi'], true));
    }

    public static function activeServices(array $settings, array $services): array
    {
        return self::forwardServices($settings, $services) + self::bypassServices($settings, $services);
    }

    public static function forwardServices(array $settings, array $services): array
    {
        if (isset($settings['scopes'])) {
            $active = [];
            foreach ($settings['scopes'] as $scope) {
                $active += self::forwardServices($scope, $services);
            }
            return $active;
        }
        if (empty($settings['enabled']) || empty($settings['smartInterfaces']) ||
            (($settings['coverage'] ?? '') === 'network' && !Policy::usesMultiPath($settings['networkMode'] ?? ''))) {
            return [];
        }
        $services = self::forScope($services, $settings['scope'] ?? 'local');
        return array_filter(self::boundServices($services), static fn (array $service): bool =>
            $service['profile'] !== self::BYPASS);
    }

    public static function bypassServices(array $settings, array $services): array
    {
        if (isset($settings['scopes'])) {
            $active = [];
            foreach ($settings['scopes'] as $scope) {
                $active += self::bypassServices($scope, $services);
            }
            return $active;
        }
        if (!self::usesBypass($settings)) {
            return [];
        }
        $services = self::forScope($services, $settings['scope'] ?? 'local');
        return array_filter(self::boundServices($services), static fn (array $service): bool =>
            $service['profile'] === self::BYPASS);
    }

    public static function hasBypassDomains(array $settings, array $lists): bool
    {
        foreach (self::bypassServices($settings, $lists) as $list) {
            if (self::hasDomains($list['domains'])) {
                return true;
            }
        }
        return false;
    }

    public static function bypassTable(array $services, array $excluded = []): string
    {
        $domains = [];
        $managed = [];
        foreach ($services as $service) {
            if (!empty($service['managed'])) {
                $managed[] = self::managedDigest($service);
                continue;
            }
            array_push($domains, ...self::domainEntries($service['domains']));
        }
        // DNS listeners only know the Bypass services. The firewall also knows
        // managed VPN exclusions; those must change table contents, not its name.
        return self::tableName('bvb_', $domains, $managed);
    }

    public static function managedForwardExclusions(array $services): array
    {
        $excluded = [];
        foreach ([YouTubeRules::ID, AppleRules::ID, GoogleRules::ID, NetflixRules::ID] as $id) {
            $service = $services[$id] ?? null;
            if ($service !== null && ($service['profile'] ?? '') !== '' && $service['profile'] !== self::BYPASS) {
                array_push($excluded, ...self::addressEntries($service['domains']));
            }
        }
        return array_values(array_unique($excluded));
    }

    public static function domains(string $input): array
    {
        return self::parseList($input, false);
    }

    public static function destinations(string $input): array
    {
        return self::parseList($input, true);
    }

    public static function managedEdits(string $input): array
    {
        if (trim($input) === '') return [];
        if (strlen($input) > 131072) {
            throw new DomainException('Built-in list edits cannot exceed 128 KiB.');
        }
        $entries = self::destinations($input);
        if (count($entries) > 1000) {
            throw new DomainException('A built-in list can have up to 1,000 edited entries.');
        }
        return $entries;
    }

    public static function effectiveManagedDestinations(string $id, array $include = [], array $exclude = []): array
    {
        $base = match ($id) {
            YouTubeRules::ID => YouTubeRules::destinations(),
            AppleRules::ID => AppleRules::destinations(),
            GoogleRules::ID => GoogleRules::destinations(),
            NetflixRules::ID => NetflixRules::destinations(),
            ChinaRules::ID => ChinaRules::destinations(),
            default => throw new DomainException('Choose a built-in Multi-Path list.'),
        };
        return self::applyManagedEdits($base, $include, $exclude);
    }

    public static function applyManagedEdits(array $base, array $include, array $exclude): array
    {
        $entries = array_fill_keys([...$base, ...$include], true);
        foreach ($exclude as $entry) unset($entries[$entry]);
        return array_keys($entries);
    }

    private static function withManagedEdits(array $service, array $row): array
    {
        $service['include'] = self::managedEdits((string)($row['include'] ?? ''));
        $service['exclude'] = self::managedEdits((string)($row['exclude'] ?? ''));
        if ($service['domains'] !== []) {
            $service['domains'] = self::applyManagedEdits($service['domains'], $service['include'], $service['exclude']);
            $service['entryCount'] = count($service['domains']);
        }
        return $service;
    }

    /** Large lists are content addressed so a failed apply or config rollback keeps the old data intact. */
    public static function storeDestinations(array $destinations): string
    {
        $text = implode("\n", $destinations);
        if (count($destinations) <= 1000 && strlen($text) <= self::INLINE_BYTES) {
            return implode(',', $destinations);
        }
        if (count($destinations) > self::MAX_DOMAINS || strlen($text) > self::MAX_DOMAIN_BYTES) {
            throw new DomainException('The normalized Multi-Path list exceeds 50,000 entries or 8 MiB.');
        }
        $digest = hash('sha256', $text);
        $compressed = gzencode($text, 6);
        if ($compressed === false) {
            throw new \RuntimeException('The Multi-Path list could not be compressed.');
        }
        Policy::writeState(self::FILE_PREFIX . $digest . '.txt.gz', $compressed);
        return self::FILE_MARKER . $digest;
    }

    public static function storedDestinations(string $value): array
    {
        if (!str_starts_with($value, self::FILE_MARKER)) {
            return self::destinations($value);
        }
        $digest = substr($value, strlen(self::FILE_MARKER));
        if (!preg_match('/^[0-9a-f]{64}$/D', $digest)) {
            throw new DomainException('A saved Multi-Path list reference is invalid.');
        }
        static $cache = [];
        if (isset($cache[$digest])) {
            return $cache[$digest];
        }
        $path = Policy::stateDirectory() . '/' . self::FILE_PREFIX . $digest . '.txt.gz';
        $compressed = @file_get_contents($path);
        $text = $compressed === false || strlen($compressed) > self::MAX_COMPRESSED_BYTES
            ? false : @gzdecode($compressed, self::MAX_DOMAIN_BYTES + 1);
        if (!is_string($text) || strlen($text) > self::MAX_DOMAIN_BYTES ||
            !hash_equals($digest, hash('sha256', $text))) {
            throw new DomainException('A saved Multi-Path list is missing or damaged. Restore its settings backup.');
        }
        $destinations = self::destinations($text);
        if (implode("\n", $destinations) !== $text) {
            throw new DomainException('A saved Multi-Path list is malformed. Restore its settings backup.');
        }
        return $cache[$digest] = $destinations;
    }

    public static function checkTotalDestinations(array $services): void
    {
        $total = 0;
        $bytes = 0;
        foreach ($services as $service) {
            if (!empty($service['managed']) || in_array($service['id'] ?? '',
                [ChinaRules::ID, YouTubeRules::ID, AppleRules::ID, GoogleRules::ID], true)) {
                continue;
            }
            $total += count($service['domains']);
            foreach ($service['domains'] as $destination) {
                $bytes += strlen($destination) + 1;
            }
        }
        if ($total > self::MAX_TOTAL_DESTINATIONS) {
            throw new DomainException('Custom Multi-Path lists exceed 250,000 total destinations.');
        }
        if ($bytes > self::MAX_TOTAL_BYTES) {
            throw new DomainException('Custom Multi-Path lists exceed 32 MiB of total destinations.');
        }
    }

    private static function parseList(string $input, bool $allowAddresses): array
    {
        if (strlen($input) > self::MAX_DOMAIN_BYTES) {
            throw new DomainException('The Multi-Path destination list is too long.');
        }
        $input = preg_replace('/^\xEF\xBB\xBF/', '', $input);
        $input = preg_replace('/#[^\r\n]*/', '', $input);
        $destinations = [];
        foreach (preg_split('/[\s,]+/', trim($input), -1, PREG_SPLIT_NO_EMPTY) as $item) {
            if ($allowAddresses && (str_contains($item, '/') || filter_var($item, FILTER_VALIDATE_IP))) {
                if (!str_contains($item, '/')) {
                    $item .= str_contains($item, ':') ? '/128' : '/32';
                }
                $prefix = Policy::cidr($item, false);
                if ($prefix === null) {
                    throw new DomainException('Enter a valid IP address or CIDR between /1 and /32 for IPv4, or /1 and /128 for IPv6.');
                }
                $destinations[$prefix] = true;
                continue;
            }
            $domain = strtolower($item);
            $explicitSuffix = str_starts_with($domain, '*.') || str_starts_with($domain, '.');
            $domain = rtrim(substr($domain, str_starts_with($domain, '*.') ? 2 : (int)$explicitSuffix), '.');
            $topLevel = !str_contains($domain, '.');
            if (
                strlen($domain) > 253 ||
                !preg_match('/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/D', $domain) ||
                ($topLevel && (!$explicitSuffix || in_array($domain, [
                    'arpa', 'example', 'internal', 'invalid', 'local', 'localhost', 'onion', 'test'
                ], true))) ||
                self::matches($domain, 'home.arpa') || self::matches($domain, 'local')
            ) {
                throw new DomainException($allowAddresses
                    ? 'Enter a DNS domain such as netflix.com or *.cn, an IP address, or a CIDR. Local domains are excluded.'
                    : 'Enter a DNS domain such as netflix.com or a suffix such as *.cn. Local domains and IPs are excluded.');
            }
            $destinations[$topLevel ? '.' . $domain : $domain] = true;
        }
        if (count($destinations) < 1 || count($destinations) > self::MAX_DOMAINS) {
            throw new DomainException('Add between one and ' . self::MAX_DOMAINS . ' unique destinations per list.');
        }
        return array_keys($destinations);
    }

    public static function testHostname(array $destinations): string
    {
        $domains = array_values(array_filter(self::domainEntries($destinations),
            static fn (string $name): bool => !str_starts_with($name, '.')));
        if ($domains === []) {
            throw new DomainException('Add a specific domain to test this list.');
        }
        if (in_array('youtube.com', $domains, true)) {
            return 'www.youtube.com';
        }
        return $domains[0];
    }

    public static function matches(string $name, string $suffix): bool
    {
        $suffix = ltrim($suffix, '.');
        return $name === $suffix || str_ends_with($name, '.' . $suffix);
    }

    /** Existing same-class destinations already passed overlap validation. */
    public static function needsOverlapCheck(?array $previous, string $profile, array $destinations,
        bool $destinationOnly = false): bool
    {
        $old = $previous['profile'] ?? '';
        if ($previous === null || $old === '' ||
            (($old === self::BYPASS) !== ($profile === self::BYPASS))) {
            return true;
        }
        if ($destinationOnly) {
            // A server swap does not edit the list, even if a managed feed changed
            // while the destination picker was open.
            return false;
        }
        return ($previous['scope'] ?? 'both') !== 'both' ||
            ($previous['domains'] ?? null) !== $destinations;
    }

    public static function checkOverlap(array $services, string $editedId, array $destinations,
        string $editedName = 'This list'): void
    {
        $existing = [];
        $parents = [];
        $addresses = [];
        $names = [];
        foreach ($services as $id => $service) {
            if ($id === $editedId) {
                continue;
            }
            $otherList = (string)($service['name'] ?? 'Another list');
            $names[(string)$id] = $otherList;
            foreach (self::domainEntries($service['domains']) as $entry) {
                $domain = ltrim($entry, '.');
                // Keep one compact owner/entry string per suffix; managed feeds
                // can contain more than 100,000 domains on small routers.
                $detail = $id . "\0" . $entry;
                $existing[$domain] ??= $detail;
                foreach (self::parentDomains($domain) as $parent) {
                    $parents[$parent] ??= $detail;
                }
            }
            foreach (self::addressEntries($service['domains']) as $entry) {
                $addresses[$entry] ??= (string)$id;
            }
        }
        $conflicts = [];
        foreach (self::domainEntries($destinations) as $entry) {
            $domain = ltrim($entry, '.');
            $match = $existing[$domain] ?? $parents[$domain] ?? null;
            if ($match === null) {
                foreach (self::parentDomains($domain) as $parent) {
                    if (isset($existing[$parent])) {
                        $match = $existing[$parent];
                        break;
                    }
                }
            }
            if ($match !== null) {
                [$owner, $otherEntry] = explode("\0", $match, 2);
                $conflicts[] = [
                    'kind' => 'domain', 'list' => $editedName, 'entry' => $entry,
                    'otherList' => $names[$owner] ?? 'Another list', 'otherEntry' => $otherEntry
                ];
                if (count($conflicts) >= 12) {
                    break;
                }
            }
        }
        $pending = self::addressEntries($destinations);
        if (count($conflicts) < 12 && $pending !== [] && $addresses !== []) {
            foreach (self::addressOverlaps($addresses, $names, $pending, $editedName, 12 - count($conflicts)) as $conflict) {
                $conflicts[] = $conflict;
            }
        }
        if ($conflicts !== []) {
            throw new ListOverlap($conflicts);
        }
    }

    private static function addressOverlaps(array $existing, array $names, array $pending,
        string $editedName, int $limit): array
    {
        $ranges = [];
        foreach ([array_keys($existing), $pending] as $current => $prefixes) {
            foreach ($prefixes as $network) {
                [$ip, $prefix] = explode('/', $network);
                $start = inet_pton($ip);
                $width = strlen($start);
                $end = $start;
                for ($byte = 0; $byte < $width; $byte++) {
                    $hostBits = min(8, max(0, $byte * 8 + 8 - (int)$prefix));
                    $end[$byte] = chr(ord($start[$byte]) | ((1 << $hostBits) - 1));
                }
                $ranges[$width][] = [
                    'start' => $start, 'end' => $end, 'side' => $current,
                    'entry' => $network,
                    'otherList' => $current === 0 ? ($names[$existing[$network]] ?? 'Another list') : ''
                ];
            }
        }
        $conflicts = [];
        foreach ($ranges as $family) {
            usort($family, static fn (array $a, array $b): int => strcmp($a['start'], $b['start']));
            $farthest = [null, null];
            foreach ($family as $range) {
                $side = $range['side'];
                $other = $farthest[1 - $side];
                if ($other !== null && strcmp($range['start'], $other['end']) <= 0) {
                    $ours = $side === 1 ? $range : $other;
                    $theirs = $side === 0 ? $range : $other;
                    $conflicts[] = [
                        'kind' => 'IP range', 'list' => $editedName, 'entry' => $ours['entry'],
                        'otherList' => $theirs['otherList'], 'otherEntry' => $theirs['entry']
                    ];
                    if (count($conflicts) >= $limit) return $conflicts;
                }
                if ($farthest[$side] === null || strcmp($range['end'], $farthest[$side]['end']) > 0) {
                    $farthest[$side] = $range;
                }
            }
        }
        return $conflicts;
    }

    private static function parentDomains(string $domain): \Generator
    {
        while (($dot = strpos($domain, '.')) !== false) {
            $domain = substr($domain, $dot + 1);
            yield $domain;
        }
    }

    private static function domainEntries(array $destinations): array
    {
        return array_filter($destinations, static fn (string $entry): bool => !str_contains($entry, '/'));
    }

    public static function hasDomains(array $destinations): bool
    {
        return self::domainEntries($destinations) !== [];
    }

    public static function addressEntries(array $destinations): array
    {
        return array_values(array_filter($destinations, static fn (string $entry): bool => str_contains($entry, '/')));
    }

    public static function table(array $service): string
    {
        if (!empty($service['managed']) && self::hasDomains($service['domains'])) {
            return self::tableName('bvs_', [], [$service['id'], self::managedDigest($service)]);
        }
        return self::tableName('bvs_', self::domainEntries($service['domains']), [$service['id']]);
    }

    private static function managedDigest(array $service): string
    {
        $base = match ($service['id'] ?? '') {
            YouTubeRules::ID => YouTubeRules::digest(),
            AppleRules::ID => AppleRules::digest(),
            GoogleRules::ID => GoogleRules::digest(),
            NetflixRules::ID => NetflixRules::digest(),
            default => ChinaRules::digest(),
        };
        if (($service['include'] ?? []) === [] && ($service['exclude'] ?? []) === []) return $base;
        return hash('sha256', $base . "\0" . implode("\n", $service['include']) . "\0" . implode("\n", $service['exclude']));
    }

    /** Carry DNS-learned addresses forward when upgrading from exit-specific tables. */
    public static function migrateLegacyLearnedTables(array $settings, array $services, array $routes): void
    {
        $active = self::forwardServices($settings, $services);
        if ($active === []) {
            return;
        }
        $stats = self::learnedTableStats();
        foreach ($active as $service) {
            if (!self::hasDomains($service['domains'])) {
                continue;
            }
            $current = self::table($service);
            if (empty($stats[$current]['referenced'])) {
                continue;
            }
            foreach (array_unique([...array_keys($routes), (string)$service['profile']]) as $profile) {
                $legacy = !empty($service['managed'])
                    ? self::tableName('bvs_', [], [$service['id'], $profile, self::managedDigest($service)])
                    : self::tableName('bvs_', self::domainEntries($service['domains']), [$service['id'], $profile]);
                if ($legacy === $current || empty($stats[$legacy]['count'])) {
                    continue;
                }
                Resolver::command(['/sbin/pfctl', '-t', $legacy, '-T', 'expire', (string)self::TABLE_MAX_AGE]);
                $raw = Resolver::command(['/sbin/pfctl', '-t', $legacy, '-T', 'show']);
                $addresses = array_values(array_unique(array_filter(array_map('trim', explode("\n", $raw)),
                    static fn (string $ip): bool => filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false)));
                foreach (array_chunk($addresses, self::MAX_ADDRESS_TEST_BATCH) as $batch) {
                    Resolver::command(['/sbin/pfctl', '-t', $current, '-T', 'add', ...$batch]);
                }
            }
        }
    }

    public static function addressTable(array $service): string
    {
        if (!empty($service['managed']) && self::addressEntries($service['domains']) !== []) {
            return self::tableName('bvi_', [], [$service['id'], (string)$service['profile'], self::managedDigest($service)]);
        }
        return self::tableName('bvi_', self::addressEntries($service['domains']), [$service['id'], $service['profile']]);
    }

    public static function bypassAddressTable(array $services, array $excluded = []): string
    {
        return self::tableName('bvx_', self::addressEntries(array_merge(...array_column($services, 'domains'))), $excluded);
    }

    private static function tableName(string $prefix, array $entries, array $identity = []): string
    {
        $entries = array_unique($entries);
        sort($entries, SORT_STRING);
        return $prefix . substr(hash('sha256', implode(',', [...$identity, ...$entries])), 0, 24);
    }

    public static function profileDns(array $profile): array
    {
        return array_values(array_filter(
            $profile['dns'] ?? [],
            static fn ($ip) => is_string($ip) && filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)
        ));
    }

    public static function canResolve(array $profile): bool
    {
        return isset($profile['proxyDns']) || self::profileDns($profile) !== [];
    }

    public static function dnsDirectives(
        array $services,
        array $profiles,
        array $bypassUpstreams = [],
        ?int $forwardPort = null,
        bool $forwardOnly = false,
        ?array $availableServices = null,
        ?callable $dnsPortFor = null
    ): array {
        $lines = [];
        $bypassLists = array_filter($services, static fn (array $service): bool =>
            ($service['profile'] ?? '') === self::BYPASS);
        $bypassTable = $bypassLists === [] ? '' : self::bypassTable($bypassLists, self::managedForwardExclusions($services));
        $bypassSuffixes = [];
        foreach ($bypassLists as $service) {
            foreach (self::domainEntries($service['domains']) as $domain) {
                $bypassSuffixes[ltrim($domain, '.')] = true;
            }
        }
        foreach (self::boundServices($services) as $service) {
            $profile = $profiles[$service['profile']] ?? [];
            $source = explode('/', $profile['address'] ?? '')[0];
            $servers = self::profileDns($profile);
            $bypass = $service['profile'] === self::BYPASS;
            if ($bypass && $forwardOnly) {
                continue;
            }
            $table = $bypass ? $bypassTable : self::table($service);
            $serviceDomains = self::domainEntries($service['domains']);
            if (!empty($service['managed']) || count($serviceDomains) > 1000) {
                // Keep the large ruleset out of config.xml and avoid one dnsmasq line per domain.
                foreach (array_chunk($serviceDomains, 128) as $chunk) {
                    if (!$bypass) {
                        $chunk = array_values(array_filter($chunk, static function (string $name) use ($bypassSuffixes): bool {
                            $name = ltrim($name, '.');
                            if (isset($bypassSuffixes[$name])) {
                                return false;
                            }
                            foreach (self::parentDomains($name) as $parent) {
                                if (isset($bypassSuffixes[$parent])) {
                                    return false;
                                }
                            }
                            return true;
                        }));
                    }
                    if ($chunk === []) {
                        continue;
                    }
                    $names = implode('/', array_map(static fn (string $name): string => ltrim($name, '.'), $chunk));
                    if ($bypass) {
                        $lines[] = "ipset=/{$names}/{$table}";
                        if ($bypassUpstreams === []) {
                            $lines[] = "local=/{$names}/";
                        }
                        foreach ($bypassUpstreams as $upstream) {
                            $lines[] = "server=/{$names}/{$upstream}";
                        }
                    } elseif ($availableServices !== null && !isset($availableServices[$service['id']])) {
                        $lines[] = "local=/{$names}/";
                    } elseif ($forwardPort !== null) {
                        $lines[] = "server=/{$names}/127.0.0.1#{$forwardPort}";
                    } else {
                        $lines[] = "ipset=/{$names}/{$table}";
                        if ($forwardOnly) {
                            $dnsPort = (int)($profile['dnsPort'] ?? 0);
                            $dnsPort = $dnsPortFor !== null && Resolver::allowedPort($dnsPort)
                                ? $dnsPortFor($dnsPort) : $dnsPort;
                            $lines[] = Resolver::allowedPort($dnsPort)
                                ? "server=/{$names}/127.0.0.1#{$dnsPort}"
                                : "local=/{$names}/";
                        } elseif (isset($profile['proxyDns'])) {
                            $lines[] = "server=/{$names}/127.0.0.1#{$profile['proxyDns']}";
                        } elseif (!filter_var($source, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) || $servers === []) {
                            $lines[] = "local=/{$names}/";
                        } else {
                            foreach ($servers as $server) {
                                $lines[] = "server=/{$names}/{$server}@{$source}";
                            }
                        }
                    }
                }
                continue;
            }
            foreach (self::domainEntries($service['domains']) as $domain) {
                $domain = ltrim($domain, '.');
                if ($bypass) {
                    $lines[] = "ipset=/{$domain}/{$table}";
                    if ($bypassUpstreams === []) {
                        $lines[] = "local=/{$domain}/";
                    }
                    foreach ($bypassUpstreams as $upstream) {
                        $lines[] = "server=/{$domain}/{$upstream}";
                    }
                    continue;
                }
                // An explicit bypass applies to all names below its suffix, even with a more specific VPN list.
                foreach (self::parentDomains($domain) as $parent) {
                    if (isset($bypassSuffixes[$parent])) {
                        continue 2;
                    }
                }
                if (isset($bypassSuffixes[$domain])) {
                    continue;
                }
                if ($availableServices !== null && !isset($availableServices[$service['id']])) {
                    // A more general upstream must never classify a failed override through the base tunnel.
                    $lines[] = "local=/{$domain}/";
                    continue;
                }
                if ($forwardPort !== null) {
                    $lines[] = "server=/{$domain}/127.0.0.1#{$forwardPort}";
                    continue;
                }
                $lines[] = "ipset=/{$domain}/{$table}";
                if ($forwardOnly) {
                    $dnsPort = (int)($profile['dnsPort'] ?? 0);
                    $dnsPort = $dnsPortFor !== null && Resolver::allowedPort($dnsPort)
                        ? $dnsPortFor($dnsPort) : $dnsPort;
                    $lines[] = Resolver::allowedPort($dnsPort)
                        ? "server=/{$domain}/127.0.0.1#{$dnsPort}"
                        : "local=/{$domain}/";
                    continue;
                }
                if (isset($profile['proxyDns'])) {
                    $lines[] = "server=/{$domain}/127.0.0.1#{$profile['proxyDns']}";
                    continue;
                }
                if (!filter_var($source, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) || $servers === []) {
                    $lines[] = "local=/{$domain}/";
                    continue;
                }
                foreach ($servers as $server) {
                    $lines[] = "server=/{$domain}/{$server}@{$source}";
                }
            }
        }
        return $lines;
    }

    public static function active(array $settings, array $services): bool
    {
        return self::activeServices($settings, $services) !== [];
    }

    public static function matchedAddresses(string $table, array $addresses): array
    {
        if (!self::validAddressTest($table, $addresses)) {
            return [];
        }
        $backend = new Backend();
        $learned = [];
        foreach (array_chunk(array_unique($addresses), self::MAX_ADDRESS_TEST_BATCH) as $batch) {
            $raw = $backend->configdpRun('blankvpn matched_service_addresses', [$table, implode(',', $batch)], false, 10);
            $matches = json_decode($raw, true);
            if (!is_array($matches)) {
                throw new \RuntimeException('The live Multi-Path destination table could not be read.');
            }
            array_push($learned, ...$matches);
        }
        return array_values(array_intersect($addresses, $learned));
    }

    public static function testLearnedAddresses(string $table, string $input): array
    {
        if (strlen($input) > 16 * self::MAX_ADDRESS_TEST_BATCH) {
            throw new \InvalidArgumentException('Invalid Multi-Path destination test.');
        }
        $addresses = explode(',', $input);
        if (count($addresses) > self::MAX_ADDRESS_TEST_BATCH || !self::validAddressTest($table, $addresses)) {
            throw new \InvalidArgumentException('Invalid Multi-Path destination test.');
        }
        // FreeBSD pfctl returns 2 if any tested address is absent.
        $output = Resolver::command(['/sbin/pfctl', '-v', '-t', $table, '-T', 'test', ...$addresses],
            successStatuses: [0, 2]);
        preg_match_all('/^M[ \t]+([0-9.]+)[ \t]*$/m', $output, $matches);
        return array_values(array_intersect($addresses, $matches[1]));
    }

    private static function validAddressTest(string $table, array $addresses): bool
    {
        return preg_match('/^bvs_[a-f0-9]{24}$/D', $table) === 1 &&
            !array_filter($addresses, static fn ($ip): bool =>
                !is_string($ip) || !filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4));
    }

    public static function status(): array
    {
        $raw = (new Backend())->configdRun('blankvpn smart_status', false, 10);
        $result = json_decode($raw, true);
        return is_array($result) ? $result : [];
    }

    private static function learnedTables(array $settings, array $services): array
    {
        $hasDomains = static fn (array $service): bool => self::hasDomains($service['domains']);
        $forward = array_filter(self::forwardServices($settings, $services), $hasDomains);
        $bypass = array_filter(self::bypassServices($settings, $services), $hasDomains);
        $tables = array_map(self::table(...), $forward);
        return $bypass === [] ? $tables : $tables + array_fill_keys(array_keys($bypass),
            self::bypassTable($bypass, self::managedForwardExclusions($services)));
    }

    private static function allLearnedTables(array $settings, array $services): array
    {
        $tables = [];
        foreach (Policy::scopes($settings) as $scope) {
            foreach (self::learnedTables($scope, $services) as $id => $table) {
                $tables[$id][$table] = true;
            }
        }
        return $tables;
    }

    public static function countLearned(array $settings, array $services): array
    {
        $tables = self::allLearnedTables($settings, $services);
        if ($tables === []) {
            return [];
        }
        return self::countLearnedRows($tables, self::learnedTableStats(),
            count(self::managedForwardExclusions($services)));
    }

    private static function countLearnedRows(array $tables, array $stats, int $exclusions): array
    {
        return array_map(static function (array $names) use ($stats, $exclusions): ?int {
            $count = 0;
            $found = false;
            foreach (array_keys($names) as $name) {
                if (!isset($stats[$name])) {
                    continue;
                }
                $found = true;
                // PF includes the static negated prefixes in its table count.
                // They keep Bypass from claiming streaming destinations, but
                // they are not DNS-learned addresses.
                $count += max(0, $stats[$name]['count'] - (str_starts_with($name, 'bvb_') ? $exclusions : 0));
            }
            return $found ? $count : null;
        }, $tables);
    }

    /** Keep bounded DNS-learned destinations available to clients that cache DNS across a router reboot. */
    public static function snapshotLearned(array $settings, array $services): void
    {
        $tables = self::cacheableTables($settings, $services);
        if ($tables === []) {
            return;
        }
        $stats = self::learnedTableStats();
        $addresses = [];
        $remaining = self::MAX_CACHED_ADDRESSES;
        foreach ($tables as $table) {
            if (!isset($stats[$table]) || $stats[$table]['count'] > self::MAX_CACHED_PER_TABLE) {
                continue;
            }
            $raw = Resolver::command(['/sbin/pfctl', '-t', $table, '-T', 'show']);
            $rows = self::cacheAddresses(explode("\n", $raw));
            if (count($rows) > self::MAX_CACHED_PER_TABLE || count($rows) > $remaining) {
                continue;
            }
            $addresses[$table] = $rows;
            $remaining -= count($rows);
        }
        $path = Policy::STATE_DIR . '/' . self::LEARNED_CACHE;
        $previous = self::readLearnedCache($path);
        $now = time();
        if (($previous['tables'] ?? null) === $addresses && ($previous['savedAt'] ?? 0) >= $now - 600) {
            return;
        }
        $json = json_encode(['version' => 1, 'savedAt' => $now, 'tables' => $addresses], JSON_THROW_ON_ERROR);
        if (strlen($json) <= self::MAX_CACHE_BYTES) {
            Policy::writeState(self::LEARNED_CACHE, $json);
        }
    }

    /** Restore only matching current service tables, after PF has installed the boot's guarded routes. */
    public static function restoreLearned(array $settings, array $services, int $bootTime, bool $force = false): void
    {
        if ($bootTime <= 0) {
            return;
        }
        $marker = self::readLearnedCache(Policy::STATE_DIR . '/' . self::LEARNED_BOOT);
        if (!$force && ($marker['boot'] ?? null) === $bootTime) {
            return;
        }
        $cache = self::readLearnedCache(Policy::STATE_DIR . '/' . self::LEARNED_CACHE);
        foreach (self::restorableLearned($cache, self::cacheableTables($settings, $services), time()) as $table => $rows) {
            foreach (array_chunk($rows, self::MAX_ADDRESS_TEST_BATCH) as $batch) {
                Resolver::command(['/sbin/pfctl', '-t', $table, '-T', 'add', ...$batch]);
            }
        }
        Policy::writeState(self::LEARNED_BOOT, json_encode(['boot' => $bootTime], JSON_THROW_ON_ERROR));
    }

    public static function restorableLearned(array $cache, array $activeTables, int $now): array
    {
        $savedAt = $cache['savedAt'] ?? 0;
        if (($cache['version'] ?? null) !== 1 || !is_int($savedAt) || $savedAt < $now - self::TABLE_MAX_AGE ||
            $savedAt > $now || !is_array($cache['tables'] ?? null)) {
            return [];
        }
        $allowed = array_fill_keys($activeTables, true);
        $remaining = self::MAX_CACHED_ADDRESSES;
        $restored = [];
        foreach (array_intersect_key($cache['tables'], $allowed) as $table => $rows) {
            if (!is_array($rows) || count($rows) > self::MAX_CACHED_PER_TABLE || count($rows) > $remaining) {
                continue;
            }
            $valid = self::cacheAddresses($rows);
            if (count($valid) !== count($rows)) {
                continue;
            }
            $restored[$table] = $valid;
            $remaining -= count($valid);
        }
        return $restored;
    }

    private static function cacheableTables(array $settings, array $services): array
    {
        $tables = [];
        foreach (self::forwardServices($settings, $services) as $service) {
            // YouTube clients can retain CDN answers across a router restart.
            // Only the learned table is needed. PF reloads static ranges separately.
            if ((empty($service['managed']) || $service['id'] === YouTubeRules::ID) &&
                self::hasDomains($service['domains'])) {
                $tables[self::table($service)] = true;
            }
        }
        return array_keys($tables);
    }

    private static function cacheAddresses(array $rows): array
    {
        $addresses = [];
        foreach ($rows as $row) {
            if (!is_string($row)) {
                continue;
            }
            $ip = trim($row);
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 | FILTER_FLAG_GLOBAL_RANGE)) {
                $addresses[$ip] = $ip;
            }
        }
        return array_values($addresses);
    }

    private static function readLearnedCache(string $path): array
    {
        if (is_link($path) || !is_file($path) || (fileperms($path) & 0077) !== 0 || filesize($path) > self::MAX_CACHE_BYTES) {
            return [];
        }
        $data = json_decode((string)file_get_contents($path), true, 8);
        return is_array($data) ? $data : [];
    }

    private static function learnedTableStats(): array
    {
        return self::parseLearnedTableStats(Resolver::command(['/sbin/pfctl', '-vv', '-s', 'Tables'], false));
    }

    private static function parseLearnedTableStats(string $output): array
    {
        // Restrict to Blank VPN tables in the main ruleset. An anchor may reuse a name.
        preg_match_all('/^([cpairhC-]{7})\t(bv[sb]_[a-f0-9]{24})\R\h+Addresses:\h*(\d+)\h*$/m',
            $output, $matches, PREG_SET_ORDER);
        $tables = [];
        foreach ($matches as [, $flags, $table, $count]) {
            $tables[$table] = [
                'count' => (int)$count,
                'referenced' => strpbrk($flags, 'irh') !== false,
            ];
        }
        return $tables;
    }

    public static function pruneLearnedTables(array $settings, array $services): void
    {
        // OPNsense holds this same lock while compiling and installing its PF rules.
        $lock = @fopen('/tmp/rules.debug', 'r');
        if ($lock === false) {
            return;
        }
        try {
            if (!flock($lock, LOCK_EX | LOCK_NB)) {
                return;
            }
            $active = array_replace([], ...array_values(self::allLearnedTables($settings, $services)));
            $orphans = self::orphanLearnedTables(self::learnedTableStats(), $active);
            $path = Policy::STATE_DIR . '/' . self::ORPHAN_CANDIDATES;
            $previous = is_file($path) ? json_decode((string)file_get_contents($path), true) : [];
            // Unreferenced tables must survive two hourly scans before removal.
            foreach (array_intersect_key($orphans, is_array($previous) ? $previous : []) as $table => $unused) {
                Resolver::command(['/sbin/pfctl', '-t', $table, '-T', 'kill']);
                unset($orphans[$table]);
            }
            if ($orphans !== []) {
                Policy::writeState(self::ORPHAN_CANDIDATES, json_encode($orphans, JSON_THROW_ON_ERROR));
            } elseif (is_file($path)) {
                unlink($path);
            }
        } finally {
            fclose($lock);
        }
    }

    private static function orphanLearnedTables(array $stats, array $active): array
    {
        $orphans = [];
        foreach (array_diff_key($stats, $active) as $table => $entry) {
            if (!$entry['referenced']) {
                $orphans[$table] = true;
                if (count($orphans) === self::MAX_ORPHAN_PRUNE_BATCH) {
                    break;
                }
            }
        }
        return $orphans;
    }

    public static function expire(array $settings, array $services): void
    {
        foreach (array_keys(array_replace([], ...array_values(self::allLearnedTables($settings, $services)))) as $table) {
            Resolver::command(
                ['/sbin/pfctl', '-t', $table, '-T', 'expire', (string)self::TABLE_MAX_AGE],
                false
            );
        }
    }
}
