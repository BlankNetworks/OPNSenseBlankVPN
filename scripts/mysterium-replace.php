<?php
declare(strict_types=1);

// One bounded, same-country residential replacement on an assigned OPNsense proxy.
// Run as root. Plans contain identifiers and policy fingerprints, never VPN credentials.
use OPNsense\BlankVpn\{BlankVpn, Firewall, MystVpn, Operations, Policy, ProxyCatalog, ProxyRuntime,
    SmartRouting, VpnProviders, WireGuard};
use OPNsense\Core\Config;

if (PHP_SAPI !== 'cli' || trim((string)shell_exec('/usr/bin/id -u')) !== '0') {
    exit(77);
}
umask(0077);
ini_set('display_errors', '0');
require_once '/usr/local/etc/inc/config.inc';

function requireCondition(bool $valid, string $reason): void
{
    if (!$valid) {
        throw new LogicException($reason);
    }
}

function fingerprint(string $uuid): string
{
    $model = Config::getInstance()->object()->OPNsense->BlankVpn;
    $refs = [];
    foreach ([$model->services->service, $model->assignments->assignment, $model->groups->group] as $rows) {
        foreach ($rows as $row) {
            if (str_contains($row->asXML(), $uuid)) {
                $refs[] = $row->asXML();
            }
        }
    }
    requireCondition($refs !== [], 'No assigned service or device.');
    return hash('sha256', serialize($refs));
}

function routeFor(array $plan, string $node, BlankVpn $model): array
{
    $route = ProxyRuntime::assignedRoutes($model)[$plan['id']] ?? null;
    requireCondition($route && $route['node'] === $node && $route['slot'] === $plan['slot'] &&
        $route['core'] === 'mihomo' && $route['protocol'] === 'wireguard' &&
        fingerprint($route['id']) === $plan['fingerprint'], 'Assignment or route changed.');
    return $route;
}

function makePlan(int $slot, string $regions): array
{
    $routes = ProxyRuntime::assignedRoutes(new BlankVpn());
    $route = array_column($routes, null, 'slot')[$slot] ?? null;
    $old = ProxyCatalog::managedMysterium()[$route['node'] ?? ''] ?? null;
    requireCondition($old && preg_match('/^residential-([a-z]{2})(?:-|$)/D', $old['providerLocation'], $match) === 1,
        'Expected an assigned Mysterium residential proxy.');
    $allowed = explode(',', $regions);
    foreach ($allowed as $region) {
        requireCondition(preg_match('/^[a-z0-9_-]{1,64}$/D', $region) === 1, 'Invalid region.');
    }
    return ['slot' => $slot, 'id' => $route['id'], 'old' => $route['node'], 'country' => strtoupper($match[1]),
        'regions' => $allowed, 'fingerprint' => fingerprint($route['id'])];
}

function changeBinding(array $plan, string $expected, string $replacement, string $name): void
{
    Operations::change(static function (BlankVpn $model) use ($plan, $expected, $replacement, $name) {
        routeFor($plan, $expected, $model);
        $row = $model->proxyRoutes->route->getChild($plan['id']);
        $row->node = $replacement;
        $row->name = $name;
        return ['reload' => true];
    });
    Config::getInstance()->forceReload();
}

/** Keep the exit check and the watch request on the same proxy, including DNS. */
function proxyHttps(int $port, string $url, int $limit): array
{
    requireCondition($port > 0 && $port <= 65535, 'Invalid SOCKS port.');
    $body = '';
    $handle = curl_init($url);
    if (!$handle || !curl_setopt_array($handle, [
        CURLOPT_PROXY => 'socks5h://127.0.0.1:' . $port, CURLOPT_NOPROXY => '',
        CURLOPT_PROTOCOLS_STR => 'https', CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_SSL_VERIFYHOST => 2, CURLOPT_SSL_VERIFYPEER => true, CURLOPT_ENCODING => '',
        CURLOPT_CONNECTTIMEOUT => 10, CURLOPT_TIMEOUT => 24,
        CURLOPT_WRITEFUNCTION => static function ($handle, string $chunk) use (&$body, $limit): int {
            if (strlen($body) + strlen($chunk) > $limit) {
                return 0;
            }
            $body .= $chunk;
            return strlen($chunk);
        },
    ])) {
        return [0, ''];
    }
    $sent = curl_exec($handle);
    $status = curl_getinfo($handle, CURLINFO_RESPONSE_CODE);
    return [$status, $sent && $status === 200 ? $body : ''];
}

/** Never print the trace response, which includes the exit IP. */
function countryMatches(int $port, string $expected): ?bool
{
    [, $trace] = proxyHttps($port, 'https://www.cloudflare.com/cdn-cgi/trace', 8192);
    if (preg_match_all('/^loc=([^\r\n]*)\r?$/m', $trace, $matches) !== 1 ||
        !preg_match('/^[A-Z]{2}$/D', $matches[1][0]) || $matches[1][0] === 'XX') {
        echo "Exit country unverified.\n";
        return null;
    }
    $match = $matches[1][0] === $expected;
    echo $match ? "Exit country confirmed.\n" : "Exit country mismatch.\n";
    return $match;
}

/** A generic HTTPS success can coexist with a blocked YouTube watch page. */
function watchPage(int $port, string $video): bool
{
    requireCondition(preg_match('/^[a-zA-Z0-9_-]{11}$/D', $video) === 1, 'Invalid public video ID.');
    [$status, $body] = proxyHttps($port, 'https://www.youtube.com/watch?v=' . $video, 4194304);
    $ok = $status === 200 && str_contains($body, 'ytInitialPlayerResponse') &&
        preg_match('/"playabilityStatus"\s*:\s*\{\s*"status"\s*:\s*"OK"/', $body) === 1;
    echo 'YouTube watch page HTTP ', $status, $ok ? " playable.\n" : " unverified.\n";
    return $ok;
}

function replaceOne(array $plan, int $round, bool $apply, ?string $video = null): int
{
    $model = new BlankVpn();
    $route = routeFor($plan, $plan['old'], $model);
    $catalog = ProxyCatalog::read();
    $old = ProxyCatalog::managedMysterium()[$plan['old']] ?? [];
    requireCondition(($old['sources'] ?? []) === ['managed-mysterium'] &&
        str_starts_with($old['providerLocation'], 'residential-' . strtolower($plan['country'])) &&
        empty($old['disabled']) && !in_array($catalog['subscriptionTunnel']['id'] ?? '',
            ['proxy-' . $plan['old'], $route['id']], true) &&
        count(array_keys(array_column(ProxyRuntime::routes($model), 'node'), $plan['old'], true)) === 1,
        'Original node is missing, shared or changed.');
    $myst = new MystVpn('root');
    requireCondition($myst->authStatus()['authenticated'], 'Mysterium login required.');
    $health = Firewall::health()[$route['id']] ?? [];
    if ($video !== null) {
        requireCondition(preg_match('/^[A-Z]{2}$/D', $plan['country']) === 1 && $plan['country'] !== 'XX',
            'Missing or invalid target country.');
        $services = SmartRouting::forwardServices(Policy::effectiveRouting($model), SmartRouting::services($model));
        $youtube = $services[\OPNsense\BlankVpn\YouTubeRules::ID] ?? [];
        requireCondition(($youtube['profile'] ?? '') === $route['id'] && !empty($youtube['managed']),
            'This is not the assigned YouTube route.');
        requireCondition(ProxyRuntime::ready($route), 'The YouTube route is not running.');
        $playable = watchPage($route['socksPort'], $video);
        $country = countryMatches($route['socksPort'], $plan['country']);
        if ($playable && $country === true) {
            echo "Existing YouTube route passed.\n";
            return 0;
        }
        if ($country === null && ($playable ||
            ProxyRuntime::testNode($route['node'], $route)['reachable'] !== false)) {
            echo "Existing route may still work. Leaving it unchanged.\n";
            return 75;
        }
    } elseif (($health['reachable'] ?? null) !== false) {
        if (ProxyRuntime::ready($route) && ProxyRuntime::testNode($route['node'], $route)['reachable'] === true) {
            echo "Existing route passed.\n";
            return 0;
        }
        echo "Waiting for a confirmed failure.\n";
        return 75;
    }
    $list = $myst->locations('residential');
    if ($list['stale']) {
        echo "Residential list unavailable.\n";
        return 75;
    }
    $choices = [];
    $saved = array_column(ProxyCatalog::managedMysterium(), 'providerLocation');
    foreach (Policy::routes($model) as $profile) {
        if (($profile['provider'] ?? '') === 'mysterium') {
            $saved[] = $profile['providerLocation'] ?? '';
        }
    }
    foreach ($list['locations'] as $entry) {
        if ($entry['countryCode'] === $plan['country'] && !in_array($entry['id'], $saved, true)) {
            $choices[$entry['region'] ?: 'any'] = $entry;
        }
    }
    $choices = array_values(array_filter(array_map(static fn ($r) => $choices[$r] ?? null, $plan['regions'])));
    if (!$choices) {
        echo "No unsaved target in the allowed regions.\n";
        return 75;
    }
    $location = $choices[$round % count($choices)];
    echo 'Selected ' . $plan['country'] . ' ' . ($location['region'] ?: 'any') . ".\n";
    if (!$apply) {
        return 0;
    }
    $wasReady = ProxyRuntime::ready($route);
    if ($video === null && $wasReady && ProxyRuntime::probe($route)['reachable'] === true) {
        echo "Route responded. Skipping change.\n";
        return 75;
    }
    ProxyRuntime::preflight('mihomo');
    $cfg = $myst->provision($plan['country'], 'residential', $location['region']);
    $receipt = $cfg['provisionReceipt'];
    $candidate = null;
    $switched = false;
    $verified = false;
    try {
        if (!SmartRouting::canResolve($cfg)) {
            $dns = $catalog['nodes'][$plan['old']]['config']['dns'][0] ?? '';
            requireCondition((bool)filter_var($dns, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4), 'No suitable DNS.');
            $cfg = $myst->provision($plan['country'], 'residential', $location['region'], $dns);
        }
        WireGuard::preflight($cfg['ipv4']);
        $node = VpnProviders::mysteriumProxyNode($cfg, $location['id'], $location['name']);
        requireCondition(!isset($catalog['nodes'][$node['id']]), 'Candidate already saved.');
        $node += array_intersect_key($old, array_flip(['dnsMode', 'dnsCustom']));
        if (ProxyRuntime::testMysteriumCandidate($node)['reachable'] !== true) {
            echo "Candidate failed before saving.\n";
            return 75;
        }
        $savedNode = ProxyCatalog::saveManagedMysterium($node);
        requireCondition($savedNode['id'] === $node['id'], 'Location already in use.');
        $candidate = $node['id'];
        if (ProxyRuntime::testNode($candidate)['reachable'] !== true) {
            echo "Candidate failed the isolated test.\n";
            return 75;
        }
        echo "Candidate passed DNS and repeated HTTPS.\n";
        if ($video !== null) {
            $check = ProxyRuntime::withSubscriptionSocks($candidate,
                static fn (int $port): array => ['ok' => countryMatches($port, $plan['country']) === true &&
                    watchPage($port, $video)]);
            if (!$check['ok']) {
                return 75;
            }
        }
        Config::getInstance()->forceReload();
        changeBinding($plan, $plan['old'], $candidate, $node['name']);
        $switched = true;
        $updated = new BlankVpn();
        $live = routeFor($plan, $candidate, $updated);
        if (!ProxyRuntime::ready($live) || !in_array($live['id'], ProxyRuntime::lastStatus()['active'], true) ||
            ProxyRuntime::testNode($candidate, $live)['reachable'] !== true ||
            ($video !== null && (countryMatches($live['socksPort'], $plan['country']) !== true ||
                !watchPage($live['socksPort'], $video)))) {
            echo "Assigned test failed. Restoring the previous binding.\n";
            return 75;
        }
        Operations::recordSuccessfulProbe($updated, $live);
        requireCondition((Firewall::health()[$live['id']]['reachable'] ?? false) === true, 'Health update failed.');
        $verified = true;
        try {
            $myst->completeProvision($receipt);
            ProxyCatalog::removeManagedMysterium($plan['old']);
        } catch (Throwable) {
            echo "Replacement verified. Review the previous catalog entry and provider setup record.\n";
            return 0;
        }
        echo "Replacement verified on the assigned route. Previous node removed.\n";
        return 0;
    } finally {
        if (!$verified) {
            try {
                if ($switched) {
                    try {
                        $all = Firewall::health();
                        $all[$plan['id']] = $health;
                        Policy::writeState('health.json', json_encode($all, JSON_THROW_ON_ERROR));
                    } finally {
                        changeBinding($plan, $candidate, $plan['old'], $route['name']);
                    }
                }
                Config::getInstance()->forceReload();
                $restored = routeFor($plan, $plan['old'], new BlankVpn());
                if ($switched && $wasReady) {
                    requireCondition(ProxyRuntime::ready($restored) &&
                        in_array($restored['id'], ProxyRuntime::lastStatus()['active'], true), 'Rollback incomplete.');
                }
                if ($candidate !== null) {
                    ProxyCatalog::removeManagedMysterium($candidate);
                    echo "Removed failed candidate.\n";
                }
                $myst->cancelProvision($receipt);
            } catch (Throwable) {
                throw new LogicException('Verify the original route and trial cleanup before continuing.');
            }
        }
    }
}

try {
    $watch = $argc === 5 && $argv[1] === '--apply-youtube';
    if (!$watch && ($argc !== 4 || !in_array($argv[1], ['--plan', '--check', '--apply'], true))) {
        throw new LogicException('Expected --plan SLOT REGIONS, --check/--apply PLAN ROUND or --apply-youtube PLAN ROUND VIDEO_ID.');
    }
    if ($argv[1] === '--plan') {
        requireCondition(ctype_digit($argv[2]), 'Invalid slot.');
        echo json_encode(makePlan((int)$argv[2], $argv[3]), JSON_THROW_ON_ERROR), PHP_EOL;
        exit(0);
    }
    $path = $argv[2];
    requireCondition(is_file($path) && !is_link($path) && fileowner($path) === 0 && (fileperms($path) & 0077) === 0 &&
        filesize($path) < 16384 && ctype_digit($argv[3]) && (int)$argv[3] < 24, 'Invalid plan or round.');
    $plan = json_decode(file_get_contents($path), true, 8, JSON_THROW_ON_ERROR);
    exit(Operations::exclusive(static fn () => replaceOne($plan, (int)$argv[3], $watch || $argv[1] === '--apply',
        $watch ? $argv[4] : null)));
} catch (Throwable $e) {
    if (get_class($e) === LogicException::class) {
        echo "Stopped. ", $e->getMessage(), PHP_EOL;
        exit(65);
    }
    $code = (int)$e->getCode();
    echo 'Attempt unavailable. Code ', $code, str_contains($e->getMessage(), '1337') ? ' (Mysterium 1337)' : '',
        ' at ', basename($e->getFile()), ' line ', $e->getLine(), PHP_EOL;
    exit(in_array($code, [401, 402, 403], true) ? 65 : 75);
}
