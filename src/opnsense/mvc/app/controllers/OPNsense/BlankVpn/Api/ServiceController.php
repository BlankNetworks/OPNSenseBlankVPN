<?php

namespace OPNsense\BlankVpn\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\ACL;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\BlankVpn\BlankVpn;
use OPNsense\BlankVpn\DeviceIdentity;
use OPNsense\BlankVpn\ChinaRules;
use OPNsense\BlankVpn\YouTubeRules;
use OPNsense\BlankVpn\AppleRules;
use OPNsense\BlankVpn\GoogleRules;
use OPNsense\BlankVpn\NetflixRules;
use OPNsense\BlankVpn\Diagnostics;
use OPNsense\BlankVpn\DnsStatus;
use OPNsense\BlankVpn\Firewall;
use OPNsense\BlankVpn\Ivpn;
use OPNsense\BlankVpn\Language;
use OPNsense\BlankVpn\ListOverlap;
use OPNsense\BlankVpn\Mullvad;
use OPNsense\BlankVpn\MullvadRecovery;
use OPNsense\BlankVpn\MystVpn;
use OPNsense\BlankVpn\NativeVpn;
use OPNsense\BlankVpn\OpenVpnConfig;
use OPNsense\BlankVpn\OpenVpnTunnel;
use OPNsense\BlankVpn\Operations;
use OPNsense\BlankVpn\Policy;
use OPNsense\BlankVpn\ProtonTunnels;
use OPNsense\BlankVpn\RouteGroups;
use OPNsense\BlankVpn\ProxyCatalog;
use OPNsense\BlankVpn\ProxyCores;
use OPNsense\BlankVpn\ProxyImport;
use OPNsense\BlankVpn\ProxyRuntime;
use OPNsense\BlankVpn\Resolver;
use OPNsense\BlankVpn\RepositoryRules;
use OPNsense\BlankVpn\SmartRouting;
use OPNsense\BlankVpn\TorService;
use OPNsense\BlankVpn\VpnProviders;
use OPNsense\BlankVpn\Urnetwork;
use OPNsense\BlankVpn\WireGuard;
use OPNsense\BlankVpn\WanEgress;

class ServiceController extends ApiControllerBase
{
    private const MULLVAD_SESSION = 'blankvpn_mullvad_login';

    public function routerAddressAction()
    {
        return $this->respond(static function (): array {
            $local = Resolver::dashboardAddresses()['lan'];
            $address = '';
            $wan = WanEgress::gateways()['inet'] ?? null;
            if (is_array($wan)) {
                $wanAddress = (string)($wan['address'] ?? '');
                if (filter_var($wanAddress, FILTER_VALIDATE_IP,
                    FILTER_FLAG_IPV4 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
                    $address = $wanAddress;
                } elseif (function_exists('curl_init') && $wanAddress !== '') {
                    $curl = curl_init('https://api.ipify.org');
                    if ($curl !== false) {
                        curl_setopt_array($curl, [
                            CURLOPT_RETURNTRANSFER => true,
                            CURLOPT_INTERFACE => $wanAddress,
                            CURLOPT_CONNECTTIMEOUT_MS => 1200,
                            CURLOPT_TIMEOUT_MS => 2500,
                            CURLOPT_FOLLOWLOCATION => false,
                            CURLOPT_IPRESOLVE => CURL_IPRESOLVE_V4,
                            CURLOPT_PROXY => '',
                        ]);
                        $result = curl_exec($curl);
                        if (curl_getinfo($curl, CURLINFO_RESPONSE_CODE) === 200 && is_string($result)) {
                            $candidate = trim($result);
                            if (filter_var($candidate, FILTER_VALIDATE_IP,
                                FILTER_FLAG_IPV4 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
                                $address = $candidate;
                            }
                        }
                        curl_close($curl);
                    }
                }
            }
            return ['address' => $address !== '' ? $address : $local,
                'scope' => $address !== '' ? 'public' : 'local'];
        });
    }

    public function routerDnsAction()
    {
        return $this->respond(static function (): array {
            $servers = [];
            foreach (Config::getInstance()->object()->system->dnsserver ?? [] as $entry) {
                $servers[] = (string)$entry;
            }
            return DnsStatus::probe($servers);
        });
    }

    public function setDevicePinsAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $pins = $this->request->getPost('pins', null, []);
            if (!is_array($pins) || count($pins) > 128) {
                throw new \DomainException('Too many pinned devices.');
            }
            foreach ($pins as $key) {
                if (!is_string($key) || strlen($key) > 100 || !preg_match(
                    '~^(?:tailnet/(?:[0-9a-fA-F:.]+)|[a-zA-Z0-9_.-]{1,20}/[0-9a-fA-F:]{17})$~D', $key
                )) {
                    throw new \DomainException('A pinned device identifier is invalid.');
                }
            }
            $pins = array_values(array_unique($pins));
            Operations::change(function (BlankVpn $model) use ($pins): array {
                $model->settings->devicePins = json_encode($pins, JSON_THROW_ON_ERROR);
                return [];
            });
            return ['devicePins' => $pins];
        }), true);
    }

    public function dashboardAction()
    {
        return $this->respond(function () {
            $model = new BlankVpn();
            $settings = Policy::settings($model);
            $routing = Policy::effectiveRouting($model);
            $settings['dashboardAddresses'] = Resolver::dashboardAddresses();
            $settings['tailscaleInstalled'] = is_executable('/usr/local/bin/tailscale');
            $settings['tailscaleExitAdvertised'] =
                (string)(Config::getInstance()->object()->OPNsense->tailscale->settings->advertiseExitNode ?? '') === '1';
            $port = (string)Config::getInstance()->object()->system->webgui->port;
            $settings['dashboardPort'] = ctype_digit($port) && (int)$port <= 65535 && (int)$port > 0 ? (int)$port : 443;
            $availableInterfaces = Policy::availableInterfaces();
            $settings['availableInterfaces'] = array_values($availableInterfaces);
            $profiles = Policy::profiles($model);
            $proxyRoutes = ProxyRuntime::routes($model);
            $assignments = Policy::assignments($model);
            $services = SmartRouting::services($model);
            $diagnostics = new Diagnostics();
            $lanInterfaces = array_diff(array_keys($availableInterfaces), $settings['tailscaleInterfaces']);
            $discovery = $diagnostics->devices(array_intersect($settings['interfaces'] ?: ['lan'], $lanInterfaces));
            $discovery['devices'] = array_values(array_filter($discovery['devices'],
                static fn (array $device): bool => in_array($device['interface'], $lanInterfaces, true)));
            $reservationIndex = DeviceIdentity::index($diagnostics->reservations(true), $assignments);
            $observedOwners = [];
            foreach ($discovery['devices'] as $found) {
                $observedOwners[$found['interface'] . '/' . $found['ipv4']][] = $found['mac'];
            }
            foreach ($discovery['devices'] as &$device) {
                $reserved = DeviceIdentity::effective($device, $reservationIndex);
                foreach ($assignments as $assignment) {
                    if (($assignment['kind'] ?? 'lan') !== 'lan' ||
                        $assignment['interface'] !== $device['interface'] ||
                        count(DeviceIdentity::macs($assignment)) !== 2 ||
                        !in_array($device['mac'], DeviceIdentity::macs($assignment), true) ||
                        DeviceIdentity::effective($assignment, $reservationIndex) !== $device['ipv4'] ||
                        count($device['ipv4Addresses'] ?? []) !== 1 ||
                        !in_array($device['reservationIpv4'] ?? null, [null, $device['ipv4']], true)) {
                        continue;
                    }
                    $owners = array_values(array_unique($observedOwners[$device['interface'] . '/' . $device['ipv4']] ?? []));
                    sort($owners);
                    $paired = DeviceIdentity::macs($assignment);
                    sort($paired);
                    if ($owners === $paired) {
                        $device['addressConflict'] = false;
                        $device['stable'] = true;
                    }
                    break;
                }
                $device['macBindingSupported'] = empty($device['addressConflict']) &&
                    ($reserved === $device['ipv4'] || !empty($device['leaseProvider']));
            }
            unset($device);
            $effectiveAssignments = Policy::routingAssignments($assignments, $diagnostics);
            $networkBypassSources = Policy::networkBypassSources($routing, $assignments, $diagnostics);
            $tailnet = $settings['tailscaleInstalled'] ? $diagnostics->tailnetStatus() : [];
            $settings['dashboardMagicDns'] = Resolver::magicDnsFromStatus($tailnet);
            $settings['dashboardMagicDnsAllowed'] = Resolver::dashboardHostnameAllowed(
                Config::getInstance()->object(), $settings['dashboardMagicDns']);
            $settings['tailscaleSetup'] = $diagnostics->nativeTailnetSetup($tailnet);
            $discovery['tailnetDevices'] = Diagnostics::tailnetPeers($tailnet);
            $discovery['tailnetStatusAvailable'] = ($tailnet['BackendState'] ?? '') === 'Running'
                && is_array($tailnet['Peer'] ?? null)
                && count($tailnet['Peer']) === count($discovery['tailnetDevices']);
            $runtime = $profiles === [] ? [] : WireGuard::runtimeRecords();
            $health = Firewall::health();
            $loaded = $routing['enabled'] ? Firewall::loadedRules() : [];
            $warnings = $discovery['warnings'];
            $recovery = MullvadRecovery::status();
            if (time() - ($recovery['lastChecked'] ?? 0) < 3600) {
                $warning = match ($recovery['outcome'] ?? '') {
                    'waiting' => 'A saved Mullvad device registration is missing. Automatic recovery is waiting for its retry window.',
                    'restored' => 'A missing Mullvad device registration was restored automatically. Check the account device list if this keeps happening.',
                    'retrying' => 'Mullvad rejected a missing device registration. Automatic recovery is waiting briefly before retrying its saved key.',
                    'error' => 'Automatic Mullvad device recovery could not finish. Check the saved login and Mullvad account device slots.',
                    'no-saved-login' => 'Save the Mullvad login on this router to enable automatic recovery of missing device registrations.',
                    'no-matching-login' => 'Saved Mullvad tunnels do not match the available saved Mullvad login. Sign in with the account used to add them.',
                    default => null,
                };
                if ($warning !== null) {
                    $warnings[] = $warning;
                }
            }
            if ($routing['enabled'] && $loaded === null) {
                $warnings[] = 'The active firewall rules are unavailable.';
            }
            $ownership = WireGuard::checkProfiles($profiles);
            foreach ($profiles as $id => $profile) {
                $status = WireGuard::status($profile, $runtime);
                $owned = $ownership[$id];
                if (!empty($profile['disabled'])) {
                    $status['status'] = 'Disabled';
                } elseif (!$owned['ok']) {
                    $warnings[] = $profile['name'] . ': ' . $owned['error'];
                    $status['status'] = 'Native configuration changed';
                }
                $checked = $health[$id] ?? [];
                if ($profile['relay'] !== '') {
                    $profile['provider'] = 'mullvad';
                    if ($status['status'] === 'recent handshake' &&
                        ($status['handshake'] ?? 0) < ($profile['portChangedAt'] ?? 0) &&
                        empty($checked['probeSucceeded'])) {
                        $status['status'] = 'awaiting handshake';
                        $status['handshake'] = null;
                    }
                }
                $profiles[$id] = array_intersect_key(
                    $profile,
                    array_flip(['id', 'name', 'relay', 'identity', 'interface', 'address6', 'dns', 'disabled', 'provider', 'providerLocation', 'providerServer', 'port'])
                ) + $status + [
                    'reachability' => time() - ($checked['checkedAt'] ?? 0) > 180 ? 'unverified or stale'
                        : (($checked['probeSucceeded'] ?? false) ? 'router probe succeeded' : 'router probe failed'),
                    'checkedAt' => $checked['checkedAt'] ?? null
                ];
                if (($profile['provider'] ?? '') === 'proton' && !empty($profile['protonOriginalPeer'])) {
                    $profiles[$id]['protonCanRestore'] = true;
                }
            }
            foreach (NativeVpn::routes($model) as $id => $route) {
                $checked = $health[$id] ?? [];
                $profiles[$id] = $route + [
                    'status' => !$route['configured'] ? 'Native gateway changed' :
                        ($route['address'] === '' ? 'Tunnel IPv4 unavailable' : 'Tunnel interface up'),
                    'reachability' => time() - ($checked['checkedAt'] ?? 0) > 180 ? 'unverified or stale'
                        : (($checked['probeSucceeded'] ?? false) ? 'router probe succeeded' : 'router probe failed')
                ];
            }
            $proxyStatus = ProxyRuntime::lastStatus();
            $proxyNames = [];
            $managedVpn = [];
            try {
                $proxyCatalog = ProxyCatalog::dashboardNodes(array_column($proxyRoutes, 'node'));
                $proxyNames = $proxyCatalog['names'];
                $managedVpn = $proxyCatalog['managedNord'] + $proxyCatalog['managedMysterium'] + $proxyCatalog['managedTor'];
            } catch (\RuntimeException $error) {
                $warnings[] = $error->getMessage();
            }
            foreach ($proxyRoutes as $id => $route) {
                $route['name'] = $proxyNames[$route['node']] ?? $route['name'];
                $managed = $managedVpn[$route['node']] ?? [];
                unset($managedVpn[$route['node']]);
                $checked = $health[$id] ?? [];
                $running = in_array($id, $proxyStatus['active'], true);
                $profiles[$id] = array_intersect_key($route, array_flip(['id', 'name', 'node', 'kind', 'core', 'protocol', 'interface'])) + [
                    'status' => $proxyStatus['errors'][$id] ?? ($running ? 'Local tunnel ready' : 'Proxy tunnel stopped'),
                    'reachability' => time() - ($checked['checkedAt'] ?? 0) > 300 ? 'unverified or stale'
                        : (($checked['probeSucceeded'] ?? false) ? 'proxy probe succeeded' : 'proxy probe failed'),
                    'checkedAt' => $checked['checkedAt'] ?? null
                ] + $managed;
            }
            $gatewayNames = array_column($profiles, 'name', 'interface');
            foreach ($managedVpn as $id => $server) {
                $profiles['proxy-' . $id] = ['id' => 'proxy-' . $id, 'node' => $id, 'kind' => 'proxy'] + $server;
            }
            $settings['killSwitchIpv6Interfaces'] = Policy::killSwitchIpv6Interfaces($routing, $effectiveAssignments);
            $settings['killSwitchUnboundInterfaces'] = Policy::unboundKillSwitchInterfaces(
                $routing, $effectiveAssignments, $diagnostics
            );
            $activeLists = SmartRouting::activeServices($routing, $services);
            $multiActive = SmartRouting::forwardServices($routing, $services) !== [];
            foreach ($assignments as $id => $row) {
                $rule = $loaded[Policy::marker('device', $id)] ?? null;
                $guard = ($loaded[Policy::marker('kill', $id)]['action'] ?? '') === 'block';
                $outage = ($loaded[Policy::marker('kill_outage', $id . ':inet')]['action'] ?? '') === 'block' ||
                    ($loaded[Policy::marker('kill_outage', $id . ':inet6')]['action'] ?? '') === 'block';
                $wanFallback = ($loaded[Policy::marker('wan_fallback', $id . ':inet')]['action'] ?? '') === 'pass';
                $gateway = $rule['gateway'] ?? null;
                $mode = Policy::mode($row);
                $applied = $gateway !== null ? ($gatewayNames[$gateway] ?? $gateway)
                    : match (true) {
                        $wanFallback => 'Direct internet fallback',
                        $outage => 'Kill Switch blocking internet',
                        $mode === 'multi' && $multiActive => 'Multi-Path domain lists',
                        $mode === 'full_multi' && $guard => 'Base server unavailable · Default traffic blocked',
                        $guard => 'Internet blocked',
                        default => match ($mode) {
                            'multi' => 'Waiting for domain lists',
                            'full' => 'Using regular internet',
                            'full_multi' => 'Base route unavailable',
                            default => 'Regular internet'
                        }
                    };
                $row['mode'] = $mode;
                $row['killSwitch'] = Policy::killSwitch($row);
                $row['torrentMode'] = Policy::torrentMode($row);
                $row['onDemand'] = Policy::onDemand($row);
                $row['bindMac'] = Policy::bindsMac($row);
                $row['effectiveIp'] = $effectiveAssignments[$id]['ip'];
                $row['reservationIp'] = $row['bindMac'] ? DeviceIdentity::effective($row, $reservationIndex) : null;
                $row['networkBypass'] = ($row['kind'] ?? 'lan') !== 'tailnet' && ($row['networkBypass'] ?? '') === '1';
                unset($row['networkBypassIpv6']);
                $row['paused'] = Policy::assignmentPaused($row);
                $bypassSource = $networkBypassSources[$id]['sources']['inet'] ?? null;
                $bypassPass = $loaded[Policy::marker('device_bypass', $id . ':inet')] ?? [];
                $bypassGuard = $loaded[Policy::marker('device_bypass_guard', $id . ':inet')] ?? [];
                $row['networkBypassStatus'] = match (true) {
                    !$row['networkBypass'] => '',
                    !self::networkBypassActive($settings) || $row['paused'] ||
                        !in_array($row['interface'], $lanInterfaces, true) ||
                        !in_array($row['interface'], $settings['interfaces'], true) => 'saved',
                    $settings['networkKillSwitch'] => 'kill-switch',
                    $bypassSource !== null && ($bypassPass['source'] ?? '') === $bypassSource &&
                        ($bypassPass['action'] ?? '') === 'pass' => 'direct',
                    $bypassSource !== null && ($bypassGuard['source'] ?? '') === $bypassSource &&
                        ($bypassGuard['action'] ?? '') === 'block' => 'guard',
                    default => 'pending'
                };
                $assignments[$id] = $row + [
                    'device' => $row['interface'] . '/' . (($row['kind'] ?? '') === 'tailnet' ? $row['ip'] : $row['mac']),
                    'verified' => false,
                    'killSwitchActive' => $row['killSwitch'] && ($outage ||
                        in_array($row['interface'], $settings['killSwitchUnboundInterfaces'], true)),
                    'appliedRoute' => match (true) {
                        $row['effectiveIp'] === '' => 'Waiting for DHCP reservation',
                        $row['interface'] === Policy::TAILSCALE_DEVICE && !$settings['tailscaleSetup']['ready'] =>
                            'Exit node setup needed',
                        $loaded === null => 'Firewall status unavailable',
                        $rule !== null && $row['bindMac'] && ($rule['source'] ?? '') !== $row['effectiveIp'] =>
                            'Waiting for firewall update',
                        default => $applied
                    }
                ];
            }
            $settings['networkRouting'] = [];
            foreach (Policy::scopes($routing) as $scope) {
                if ($scope['coverage'] !== 'network') {
                    continue;
                }
                foreach ($scope['interfaces'] as $interface) {
                    $id = 'network:' . $interface;
                    $rule = $loaded[Policy::marker('device', $id)] ?? [];
                    $base = ($rule['action'] ?? '') === 'pass' ? ($rule['gateway'] ?? null) : null;
                    $fallback = ($loaded[Policy::marker('wan_fallback', $id . ':inet')]['action'] ?? '') === 'pass';
                    $settings['networkRouting'][$interface] = [
                        'gateway' => $base,
                        'wanFallback' => $fallback,
                        'statusKnown' => $loaded !== null,
                        'outage' => ($loaded[Policy::marker('kill_outage', $id . ':inet')]['action'] ?? '') === 'block' ||
                            ($scope['networkMode'] === 'full_multi' && $scope['networkKillSwitch'] &&
                                $base === null && ($loaded[Policy::marker('kill', $id)]['action'] ?? '') === 'block'),
                        'blocked' => ($loaded[Policy::marker('kill', $id)]['action'] ?? null) === 'block'
                            && $scope['networkMode'] !== 'multi' && $base === null && !$fallback,
                        'blockedServices' => 0
                    ];
                }
            }
            $learned = $activeLists !== [] ? SmartRouting::status() : [];
            $bypassInterfaces = [];
            foreach (Policy::scopes($routing) as $scope) {
                if (SmartRouting::bypassServices($scope, $services) !== []) {
                    $rows = Policy::deviceAssignments($scope, $effectiveAssignments);
                    array_push($bypassInterfaces, ...array_keys(Firewall::bypassScopes($scope, $rows, $diagnostics)));
                }
            }
            foreach ($services as $id => &$service) {
                $service['learned'] = $learned[$id] ?? null;
                $service['routing'] = [];
                if (!isset($activeLists[$id])) {
                    continue;
                }
                if ($service['profile'] === SmartRouting::BYPASS) {
                    foreach ($bypassInterfaces as $interface) {
                        $tailnet = in_array($interface, $routing['scopes']['tailscale']['interfaces'] ?? [], true);
                        if (SmartRouting::forScope([$service], $tailnet ? 'tailscale' : 'local') === []) {
                            continue;
                        }
                        $kinds = [];
                        if (SmartRouting::hasDomains($service['domains'])) {
                            $kinds[] = 'learned';
                        }
                        if (SmartRouting::addressEntries($service['domains']) !== []) {
                            $kinds[] = 'static';
                        }
                        $direct = false;
                        $guard = false;
                        foreach ($kinds as $kind) {
                            $key = $interface . ':inet:' . $kind;
                            $direct = $direct || ($loaded[Policy::marker('bypass', $key)]['action'] ?? '') === 'pass';
                            $guard = $guard || ($loaded[Policy::marker('bypass_guard', $key)]['action'] ?? '') === 'block';
                        }
                        $service['routing'][$interface] = ['bypass' => $direct, 'guard' => $guard];
                    }
                    continue;
                }
                foreach ($routing['smartInterfaces'] as $interface) {
                    $tailnet = in_array($interface, $routing['scopes']['tailscale']['interfaces'] ?? [], true);
                    if (SmartRouting::forScope([$service], $tailnet ? 'tailscale' : 'local') === []) {
                        continue;
                    }
                    $key = $id . ':' . $interface;
                    $scope = $loaded[Policy::marker('combined_scope', $interface)] ??
                        $loaded[Policy::marker('smart_scope', $interface)] ?? [];
                    if (($scope['action'] ?? '') !== 'match') {
                        continue;
                    }
                    $pass = $loaded[Policy::marker('service', $key)] ?? [];
                    $dnsPass = $loaded[Policy::marker('service_dns', $key)] ?? [];
                    $gateway = ($pass['action'] ?? '') === 'pass' ? ($pass['gateway'] ?? null) : null;
                    if (($dnsPass['action'] ?? '') === 'pass') {
                        $gateway ??= $dnsPass['gateway'] ?? null;
                    }
                    $guard = ($loaded[Policy::marker('service_guard', $key)]['action'] ?? '') === 'block' ||
                        ($loaded[Policy::marker('service_dns_guard', $key)]['action'] ?? '') === 'block';
                    $service['routing'][$interface] = [
                        'gateway' => $gateway,
                        'guard' => $guard
                    ];
                    if ($guard && $gateway === null && isset($settings['networkRouting'][$interface])) {
                        $settings['networkRouting'][$interface]['blockedServices']++;
                    }
                }
            }
            unset($service);
            $settings['tailnetNetworkRouting'] = array_intersect_key($settings['networkRouting'],
                array_fill_keys($routing['scopes']['tailscale']['interfaces'] ?? [], true));
            $settings['networkRouting'] = array_diff_key($settings['networkRouting'], $settings['tailnetNetworkRouting']);
            if (!self::nativeWritesAvailable()) {
                $warnings[] = 'This build requires standard OPNsense WebGUI mode to manage native settings.';
            }
            $discovery['warnings'] = $warnings;
            $username = $this->getUserName();
            $acl = new ACL();
            $canManage = self::safeAccess(static fn (): bool => self::nativeWritesAvailable() &&
                is_string($username) && $acl->isPageAccessible($username, '/api/blankvpn/service/assign'));
            $systemUser = self::nativeWritesAvailable() ? $this->accountUser() : null;
            $accountUser = $canManage ? $systemUser : null;
            $providers = new VpnProviders();
            $savedProviders = [];
            foreach (VpnProviders::LOGIN_PROVIDERS as $provider) {
                $savedProviders[$provider] = $accountUser !== null && $providers->hasSaved($provider, $accountUser);
            }
            $mystAuth = [];
            $ivpnAuth = [];
            if ($accountUser !== null) {
                try {
                    $mystAuth = (new MystVpn($accountUser))->authStatus();
                } catch (\RuntimeException $error) {
                    $discovery['warnings'][] = $error->getMessage();
                }
                try {
                    $ivpnAuth = (new Ivpn($accountUser))->authStatus();
                } catch (\RuntimeException $error) {
                    $discovery['warnings'][] = $error->getMessage();
                }
            }
            $savedProviders['mysterium'] = !empty($mystAuth['authenticated']);
            $savedProviders['ivpn'] = !empty($ivpnAuth['saved']);
            $chinaStatus = ChinaRules::status();
            $youtubeStatus = YouTubeRules::status();
            $appleStatus = AppleRules::status();
            $googleStatus = GoogleRules::status();
            $netflixStatus = NetflixRules::status();
            $publicServices = array_map(static function (array $service): array {
                if (!empty($service['managed'])) {
                    $service['entryCount'] = (int)($service['entryCount'] ?? count($service['domains']));
                    $service['domains'] = [];
                } elseif (!empty($service['stored'])) {
                    $service['entryCount'] = count($service['domains']);
                    $service['domains'] = [];
                }
                return $service;
            }, array_values($services));
            return $discovery + self::updateAccess($systemUser, $acl) + [
                'language' => Language::dashboard(),
                'profiles' => array_values($profiles),
                'groups' => array_values(RouteGroups::all($model)),
                'proxyCores' => ProxyRuntime::capabilities(),
                'canManageCores' => self::safeAccess(static fn (): bool => self::nativeWritesAvailable() &&
                    is_string($username) && $acl->isPageAccessible($username, '/api/blankvpn/core/status')),
                'canManageBackups' => self::safeAccess(static fn (): bool => $systemUser !== null &&
                    $acl->isPageAccessible($username, '/api/blankvpn/backup/export') &&
                    !$acl->hasPrivilege($username, 'user-config-readonly')),
                'canManagePrivateBackups' => $username === 'root' && self::safeAccess(static fn (): bool =>
                    $acl->isPageAccessible($username, '/api/blankvpn/backup/privateExport') &&
                    !$acl->hasPrivilege($username, 'user-config-readonly')),
                'mullvadSignedIn' => $this->mullvadToken() !== null,
                'mullvadLoginSaved' => $accountUser !== null && (new Mullvad())->hasSavedAccount($accountUser),
                'vpnProviders' => VpnProviders::CATALOG,
                'providerAccounts' => $savedProviders,
                'mystAuth' => $mystAuth,
                'ivpnAuth' => $ivpnAuth,
                'nativeGateways' => $canManage ? array_values(NativeVpn::gateways()) : [],
                'assignments' => array_values($assignments),
                'settings' => $settings,
                'activeSmartInterfaces' => $routing['smartInterfaces'],
                'services' => $publicServices,
                'servicePresets' => SmartRouting::PRESETS,
                'chinaRules' => $chinaStatus,
                'youtubeRules' => $youtubeStatus,
                'appleRules' => $appleStatus,
                'googleRules' => $googleStatus,
                'netflixRules' => $netflixStatus,
                'canManage' => $canManage
            ];
        });
    }

    public function torStatusAction()
    {
        return $this->respond(fn () => TorService::status());
    }

    public function setTorClientAction()
    {
        return $this->respond(fn () => Operations::exclusive(
            fn () => TorService::setClient($this->flag('enabled'), trim($this->input('exitCountry', 2)))
        ), true, true);
    }

    public function setTorHostAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $enabled = $this->flag('enabled');
            if ($enabled && !$this->flag('acknowledged')) {
                throw new \DomainException('Acknowledge the exit relay requirements before enabling hosting.');
            }
            return TorService::setHost(
                $enabled, trim($this->input('nickname', 20)), trim($this->input('contact', 255)),
                trim($this->input('address', 64)), (int)$this->input('port', 5, '9001'),
                (int)$this->input('bandwidth', 7, '2048')
            );
        }), true, true, true);
    }

    public function checkTorAction()
    {
        return $this->respond(fn () => Operations::readOnly(fn () => TorService::checkConnection()), false, true);
    }

    public function dashboardUpdateAccessAction()
    {
        return $this->respond(function () {
            $systemUser = self::nativeWritesAvailable() ? $this->accountUser() : null;
            return self::updateAccess($systemUser, new ACL());
        });
    }

    public function allowDashboardHostnameAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $hostname = Resolver::magicDnsName();
            if ($hostname === '') {
                throw new \DomainException('Connect Tailscale with MagicDNS before allowing its dashboard hostname.');
            }
            $config = Config::getInstance();
            $config->lock();
            try {
                if (Resolver::allowDashboardHostname($config->object(), $hostname)) {
                    $config->save(['description' => 'Allow the Blank VPN & Proxy Tailscale dashboard hostname']);
                }
            } finally {
                $config->unlock();
            }
            return ['hostname' => $hostname];
        }), true, true);
    }

    private static function updateAccess(?string $systemUser, ACL $acl): array
    {
        $canRead = self::safeAccess(static fn (): bool => $systemUser !== null &&
            !ProxyCores::usesSystemPackages() &&
            $acl->isPageAccessible($systemUser, '/api/blankvpn/update/status'));
        return [
            'canManageUpdates' => $canRead,
            'canWriteUpdates' => $canRead && self::safeAccess(static fn (): bool =>
                $acl->hasPrivilege($systemUser, 'page-all') &&
                !$acl->hasPrivilege($systemUser, 'user-config-readonly')),
        ];
    }

    private static function safeAccess(callable $check): bool
    {
        try {
            return $check();
        } catch (\Throwable $error) {
            syslog(LOG_ERR, 'Blank VPN access check failed: ' . $error::class . ' at ' .
                basename($error->getFile()) . ':' . $error->getLine());
            return false;
        }
    }

    public function discoverDevicesAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $settings = Policy::settings(new BlankVpn());
            $interfaces = array_diff($settings['interfaces'] ?: ['lan'], $settings['tailscaleInterfaces']);
            return (new Diagnostics())->probeLanNeighbors($interfaces);
        }), true, true);
    }

    public function deviceAvailabilityAction()
    {
        return $this->respond(function () {
            $settings = Policy::settings(new BlankVpn());
            $diagnostics = new Diagnostics();
            $lanInterfaces = array_diff(array_keys(Policy::availableInterfaces()), $settings['tailscaleInterfaces']);
            $discovery = $diagnostics->devices(array_intersect($settings['interfaces'] ?: ['lan'], $lanInterfaces));
            $devices = array_values(array_map(
                static fn (array $device): array => [
                    'interface' => $device['interface'], 'mac' => $device['mac'], 'online' => $device['online'],
                ],
                array_filter($discovery['devices'],
                    static fn (array $device): bool => in_array($device['interface'], $lanInterfaces, true))
            ));
            $status = is_executable('/usr/local/bin/tailscale') ? $diagnostics->tailnetStatus() : [];
            $peers = Diagnostics::tailnetPeers($status);
            return [
                'devices' => $devices,
                'tailnetDevices' => array_map(static fn (array $peer): array => [
                    'ipv4' => $peer['ipv4'], 'ipv6' => $peer['ipv6'], 'online' => $peer['online'],
                ], $peers),
                'truncated' => $discovery['truncated'],
                'lanStatusAvailable' => !in_array('ARP table is unavailable.', $discovery['warnings'], true)
                    || !in_array('Hostwatch history is unavailable.', $discovery['warnings'], true),
                'tailnetStatusAvailable' => ($status['BackendState'] ?? '') === 'Running'
                    && is_array($status['Peer'] ?? null) && count($status['Peer']) === count($peers),
            ];
        }, false, true);
    }

    public function relaysAction()
    {
        return $this->respond(fn () => (new Mullvad())->relays(), false, true);
    }

    public function refreshRelaysAction()
    {
        return $this->respond(fn () => (new Mullvad())->relays(true), true, true);
    }

    public function testRelayAction()
    {
        return $this->respond(function () {
            $relay = $this->relay(new Mullvad(), $this->input('relay', 100));
            return ['relay' => $relay['id']] + WireGuard::pingRelay($relay['ipv4']);
        }, true, true);
    }

    public function testExitAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $model = new BlankVpn();
            $route = Policy::routes($model)[$this->input('id', 64)] ?? null;
            if ($route === null) {
                throw new \DomainException('Select a configured exit.');
            }
            $probe = $this->probeExit($model, $route);
            if (!empty($probe['reachable']) && (($route['kind'] ?? '') !== 'proxy' || ProxyRuntime::ready($route))) {
                Operations::recordSuccessfulProbe($model, $route);
            }
            return $probe;
        }), true, true);
    }

    /** Fast, read-only probe used by bounded concurrent VPN bulk pings. */
    public function pingExitAction()
    {
        return $this->respond(function () {
            $model = new BlankVpn();
            $route = Policy::routes($model, false)[$this->input('id', 64)] ?? null;
            if ($route === null || ($route['kind'] ?? '') === 'proxy') {
                throw new \DomainException('Select a saved VPN tunnel to ping.');
            }
            if (!self::routeConfigured($route)) {
                throw new \DomainException('The saved VPN tunnel is unavailable.');
            }
            $loaded = Firewall::loadedRules();
            if ($loaded === null) {
                throw new \RuntimeException('OPNsense could not read the active firewall rules.');
            }
            $targets = Firewall::probePathsInstalled($route, $loaded, Firewall::loadedNat());
            if (count($targets) !== count(Policy::PROBE_TARGETS)) {
                return ['reachable' => null, 'detail' => 'The protected VPN ping route is unavailable. Use Test to repair and verify it.'];
            }
            return ($route['kind'] ?? '') === 'native'
                ? WireGuard::probeSource($route, $targets)
                : WireGuard::probe($route, $targets);
        }, true, true);
    }

    public function testDeviceRouteAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $model = new BlankVpn();
            $settings = Policy::effectiveRouting($model);
            $id = $this->input('id', 64);
            $assignments = Policy::routingAssignments(Policy::assignments($model, true), new Diagnostics());
            $assignment = Policy::deviceAssignments($settings, $assignments)[$id] ?? null;
            if ($assignment === null ||
                $assignment['ip'] === '' || !Policy::usesBase(Policy::mode($assignment))) {
                throw new \DomainException('Assign a base server to this device before testing its route.');
            }
            $routes = Policy::routes($model);
            $assigned = $routes[$assignment['profile']] ?? null;
            if ($assigned === null) {
                throw new \DomainException('The assigned VPN or proxy is unavailable.');
            }
            $result = $this->testAppliedRoute($model, $assigned, $assignment['ip'], [Policy::marker('device', $id)],
                $assignment['failure'] === 'backup' ? ($routes[$assignment['backup']] ?? null) : null);
            if ($result['deviceTraffic'] === 'unseen' && ($assignment['kind'] ?? '') === 'tailnet' &&
                $assignment['interface'] === Policy::TAILSCALE_DEVICE) {
                $diagnostics = new Diagnostics();
                $result['offlinePeers'] = Diagnostics::offlineTailnetPeers(
                    $diagnostics->tailnetStatus(), $assignment['ip']
                );
            }
            return $result;
        }), true, true);
    }

    /** Return the route ping without waiting for health updates or client-state diagnostics. */
    public function pingDeviceRouteAction()
    {
        return $this->respond(function () {
            $model = new BlankVpn();
            $settings = Policy::effectiveRouting($model);
            $id = $this->input('id', 64);
            $assignments = Policy::routingAssignments(Policy::assignments($model, true), new Diagnostics());
            $assignment = Policy::deviceAssignments($settings, $assignments)[$id] ?? null;
            if ($assignment === null || !Policy::usesBase(Policy::mode($assignment))) {
                throw new \DomainException('Assign a base server to this device before testing its route.');
            }
            $routes = Policy::routes($model);
            $assigned = $routes[$assignment['profile']] ?? null;
            if ($assigned === null) {
                throw new \DomainException('The assigned VPN or proxy is unavailable.');
            }
            return $this->pingAppliedRoute($assigned, [Policy::marker('device', $id)],
                $assignment['failure'] === 'backup' ? ($routes[$assignment['backup']] ?? null) : null);
        }, true, true);
    }

    public function testTailnetBaseAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $model = new BlankVpn();
            $scope = Policy::effectiveRouting($model)['scopes']['tailscale'] ?? [];
            if (($scope['coverage'] ?? '') !== 'network' || !Policy::usesBase($scope['networkMode'])) {
                throw new \DomainException('Save a Tailscale Whole-Network base server before testing.');
            }
            $profile = Policy::routes($model)[$scope['networkProfile']] ?? null;
            if ($profile === null) {
                throw new \DomainException('The Tailscale base server is unavailable.');
            }
            $result = $this->testAppliedRoute($model, $profile, Policy::TAILSCALE_V4, array_map(
                static fn (string $interface): string => Policy::marker('device', 'network:' . $interface),
                $scope['interfaces']
            ));
            if ($result['deviceTraffic'] === 'unseen') {
                $diagnostics = new Diagnostics();
                $result['offlinePeers'] = Diagnostics::offlineTailnetPeers($diagnostics->tailnetStatus());
            }
            return $result;
        }), true, true);
    }

    public function pingTailnetBaseAction()
    {
        return $this->respond(function () {
            $model = new BlankVpn();
            $scope = Policy::effectiveRouting($model)['scopes']['tailscale'] ?? [];
            if (($scope['coverage'] ?? '') !== 'network' || !Policy::usesBase($scope['networkMode'])) {
                throw new \DomainException('Save a Tailscale Whole-Network base server before testing.');
            }
            $profile = Policy::routes($model)[$scope['networkProfile']] ?? null;
            if ($profile === null) {
                throw new \DomainException('The Tailscale base server is unavailable.');
            }
            return $this->pingAppliedRoute($profile, array_map(
                static fn (string $interface): string => Policy::marker('device', 'network:' . $interface),
                $scope['interfaces']
            ));
        }, true, true);
    }

    private function pingAppliedRoute(array $assigned, array $markers, ?array $backup = null): array
    {
        $loaded = Firewall::loadedRules();
        if ($loaded === null) {
            throw new \RuntimeException('OPNsense could not read the active firewall rules.');
        }
        $gateway = $loaded[$markers[0] ?? '']['gateway'] ?? null;
        $route = $gateway !== null && $gateway === ($backup['interface'] ?? null) ? $backup : $assigned;
        $active = false;
        foreach ($markers as $marker) {
            if (($loaded[$marker]['action'] ?? '') === 'pass' &&
                ($loaded[$marker]['gateway'] ?? '') === ($route['interface'] ?? null)) {
                $active = true;
                break;
            }
        }
        if (!$active) {
            return ['reachable' => false, 'detail' => 'The base tunnel is not the active device route.'];
        }
        if (($route['kind'] ?? '') === 'proxy') {
            return ProxyRuntime::ready($route) ? ProxyRuntime::testNode($route['node'], $route)
                : ['reachable' => false, 'detail' => 'The proxy tunnel is not running.'];
        }
        if (!self::routeConfigured($route)) {
            return ['reachable' => false, 'detail' => 'The saved VPN tunnel is unavailable.'];
        }
        $targets = Firewall::probePathsInstalled($route, $loaded, Firewall::loadedNat());
        if ($targets === []) {
            return ['reachable' => false, 'detail' => 'The protected VPN ping route is unavailable.'];
        }
        return ($route['kind'] ?? '') === 'native'
            ? WireGuard::probeSource($route, $targets) : WireGuard::probe($route, $targets);
    }

    private function testAppliedRoute(
        BlankVpn $model,
        array $assigned,
        string $source,
        array $markers,
        ?array $backup = null
    ): array {
        $loaded = Firewall::loadedRules();
        $gateway = $loaded[$markers[0] ?? '']['gateway'] ?? null;
        $usingBackup = $gateway !== null && $gateway === ($backup['interface'] ?? null);
        $route = $usingBackup ? $backup : $assigned;
        $probe = $this->probeExit($model, $route);
        if (!empty($probe['reachable']) && (($route['kind'] ?? '') !== 'proxy' || ProxyRuntime::ready($route))) {
            Operations::recordSuccessfulProbe($model, $route);
        }
        $loaded = Firewall::loadedRules();
        $observed = $loaded === null ? 'unavailable' : 'inactive';
        $paths = array_filter($markers, static fn (string $marker): bool =>
            ($loaded[$marker]['action'] ?? '') === 'pass' &&
            ($loaded[$marker]['gateway'] ?? '') === $route['interface']);
        $forwardingIssue = '';
        if ($paths !== []) {
            try {
                if (Policy::tailnetAddress(explode('/', $source, 2)[0]) &&
                    !Firewall::tailnetForwardingInstalled($route, $loaded, $paths, Firewall::loadedNat(), $source)) {
                    $observed = 'inactive';
                    $forwardingIssue = 'The selected tunnel is missing its Tailscale source NAT or return rule.';
                } else {
                    $observed = (new Diagnostics())->routedTraffic($source,
                        Firewall::forwardedReplyMarkers($loaded, $paths, $route));
                }
            } catch (\RuntimeException) {
                $observed = 'unavailable';
            }
        }
        return $probe + ['deviceTraffic' => $observed, 'forwardingIssue' => $forwardingIssue, 'usingBackup' => $usingBackup];
    }

    private function probeExit(BlankVpn $model, array $route): array
    {
        if (($route['kind'] ?? '') === 'proxy') {
            return ProxyRuntime::testNode($route['node'], $route);
        }
        if (!self::routeConfigured($route)) {
            $detail = ($route['kind'] ?? '') === 'native' ? 'The attached OPNsense gateway changed.'
                : (WireGuard::check($route)['error'] ?? 'The WireGuard configuration is unavailable.');
            throw new \DomainException($detail);
        }
        $loaded = Firewall::loadedRules();
        if ($loaded === null) {
            throw new \RuntimeException('Blank VPN & Proxy could not read the active firewall rules from configd.');
        }
        $targets = Firewall::probePathsInstalled($route, $loaded, Firewall::loadedNat());
        if (count($targets) !== count(Policy::PROBE_TARGETS)) {
            $settings = Policy::effectiveRouting($model);
            $assignments = Policy::deviceAssignments($settings,
                Policy::routingAssignments(Policy::assignments($model, true), new Diagnostics()));
            Operations::reloadRoutingPaths($model, $settings, $assignments, $loaded);
            $targets = Firewall::probePathsInstalled($route, Firewall::loadedRules() ?? [], Firewall::loadedNat());
            if ($targets === []) {
                throw new \RuntimeException('OPNsense did not load the protected test route and NAT exclusion. Check the exit gateway and firewall status.');
            }
        }
        return ($route['kind'] ?? '') === 'native'
            ? WireGuard::probeSource($route, $targets)
            : WireGuard::probe($route, $targets);
    }

    public function testProxyNodeAction()
    {
        return $this->respond(fn () => Operations::readOnly(
            fn () => ProxyRuntime::testNode($this->input('id', 64))
        ), true, true);
    }

    public function accountAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $user = $this->accountUser();
            $save = $this->flag('saveLogin');
            if ($save && $user === null) {
                throw new \DomainException('Use a WebGUI login to save a Mullvad account.');
            }
            $account = preg_replace('/[ \t\r\n-]+/', '', $this->input('account', 64));
            $mullvad = new Mullvad();
            $login = $mullvad->authenticate($account);
            if ($user !== null) {
                if ($save) {
                    $mullvad->saveAccount($user, $account);
                }
                $this->storeMullvadSession($user, $login);
            }
            return $login['account'] + ['saved' => $user !== null && $mullvad->savedAccount($user) === $account];
        }), true, true, true);
    }

    public function restoreMullvadAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $user = $this->accountUser();
            $mullvad = new Mullvad();
            $account = $user === null ? null : $mullvad->savedAccount($user);
            if ($account === null) {
                throw new \DomainException('There is no saved Mullvad login for this WebGUI user.');
            }
            $login = $mullvad->authenticate($account);
            $this->storeMullvadSession($user, $login);
            return $login['account'] + ['saved' => true];
        }), true, true, true);
    }

    public function mullvadAccountStatusAction()
    {
        return $this->respond(function () {
            $token = $this->mullvadToken();
            if ($token === null) {
                throw new \DomainException('Sign in to Mullvad to refresh the device slot count.');
            }
            return (new Mullvad())->accountWithToken($token);
        }, false, true, true);
    }

    public function logoutMullvadAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $user = $this->accountUser();
            if ($user !== null) {
                (new Mullvad())->saveAccount($user, null);
                $this->session->remove(self::MULLVAD_SESSION);
            }
            return [];
        }), true, true, true);
    }

    private function accountUser(): ?string
    {
        if ($this->isExternalClient() || $this->request->getScheme() !== 'https') {
            return null;
        }
        $user = $this->getUserName();
        return is_string($user) && $user !== '' ? $user : null;
    }

    private function storeMullvadSession(string $user, array $login): void
    {
        $this->session->set(self::MULLVAD_SESSION, [
            'token' => $login['token'], 'expires' => $login['expires'], 'user' => $user
        ]);
    }

    private function mullvadToken(): ?string
    {
        $user = $this->accountUser();
        if ($user === null) {
            return null;
        }
        $login = $this->session->get(self::MULLVAD_SESSION);
        return is_array($login) && ($login['expires'] ?? 0) > time() &&
            ($login['user'] ?? null) === $user ? ($login['token'] ?? null) : null;
    }

    public function registerAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $relayId = $this->input('relay', 100);
            $name = $this->name($relayId);
            $port = $this->mullvadPort(Mullvad::DEFAULT_WIREGUARD_PORT);
            $mullvad = new Mullvad();
            $token = $this->requireMullvadToken($mullvad);
            $model = new BlankVpn();
            $profiles = Policy::profiles($model);
            foreach ($profiles as $id => $profile) {
                if ($relayId !== '' && $profile['relay'] === $relayId) {
                    $saved = $mullvad->routerProfiles($token, [$id => $profile])[$id] ?? null;
                    if ($saved === null) {
                        throw new \DomainException('This server is linked to a different Mullvad account.');
                    }
                    if (!$saved['registered']) {
                        throw new \DomainException('Mullvad no longer lists this server’s device registration. Remove the saved server before adding it again.');
                    }
                    return ['profile' => $id, 'message' => 'This Mullvad server is already added.'];
                }
            }
            $relay = $this->relay($mullvad, $relayId);
            $relay['port'] = $port;
            $dnsPort = Resolver::freePort(Policy::routes($model));
            WireGuard::preflight($relay['ipv4']);
            $matched = $mullvad->routerProfiles($token, $profiles);
            $identity = $mullvad->registeredRouterIdentity($token, $profiles);
            if ($identity === null && $matched !== []) {
                throw new \DomainException('This router has saved Mullvad servers but no registered device key. Restore its saved device before adding a server.');
            }
            $identity ??= $mullvad->registerRouterWithToken($token, $relayId,
                array_unique([...array_column($profiles, 'identityKey'), ...WireGuard::identityKeys()]));
            return $this->addProfile($name, $relayId, $identity, $relay, $dnsPort)
                + ['message' => 'Mullvad server added. Choose it in Local Network or Tailscale Network to route a device.'];
        }), true, true, true);
    }

    private function requireMullvadToken(Mullvad $mullvad): string
    {
        $account = $this->input('account', 64);
        if ($account !== '') {
            return $mullvad->authenticate($account)['token'];
        }
        $token = $this->mullvadToken();
        if ($token !== null) {
            return $token;
        }
        $user = $this->accountUser();
        $saved = $user === null ? null : $mullvad->savedAccount($user);
        if ($saved === null) {
            throw new \DomainException('Sign in to Mullvad before adding a server.');
        }
        $login = $mullvad->authenticate($saved);
        $this->storeMullvadSession($user, $login);
        return $login['token'];
    }

    public function retargetProfileAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $id = $this->input('id', 64);
            $relayId = $this->input('relay', 100);
            $model = new BlankVpn();
            $profiles = Policy::profiles($model);
            $mullvad = new Mullvad();
            $token = $this->requireMullvadToken($mullvad);
            $profile = isset($profiles[$id]) ? ($mullvad->routerProfiles($token, [$id => $profiles[$id]])[$id] ?? null) : null;
            if (empty($profile['registered'])) {
                throw new \DomainException('Choose a registered Mullvad tunnel linked to this account.');
            }
            foreach ($profiles as $candidateId => $candidate) {
                if ($candidateId !== $id && $candidate['relay'] === $relayId) {
                    throw new \DomainException('This Mullvad server is already added.');
                }
            }
            if ($profile['relay'] === $relayId) {
                return ['profile' => $id, 'message' => 'This Mullvad server is already added.'];
            }
            $relay = $this->relay($mullvad, $relayId);
            $savedPort = (int)($profile['port'] ?? 0);
            if (in_array($savedPort, Mullvad::WIREGUARD_PORTS, true)) {
                $relay['port'] = $savedPort;
            }
            return $this->switchMullvadServer($profile, $relayId, $relay);
        }), true, true, true);
    }

    private function switchMullvadServer(array $profile, string $relayId, array $relay): array
    {
        $id = $profile['id'];
        $result = Operations::change(function (BlankVpn $model) use ($profile, $id, $relayId, $relay) {
            foreach (Policy::assignments($model) as $row) {
                if ($row['profile'] === $id || $row['backup'] === $id) {
                    throw new \DomainException('Move all devices off this tunnel before switching servers.');
                }
            }
            $this->requireUnusedByRouting($model, $id);
            $node = $model->profiles->profile->getChild($id);
            $ownership = WireGuard::retarget($profile, $relay);
            if (!empty($profile['disabled'])) {
                WireGuard::setEnabled($ownership, true);
            }
            unset($ownership['disabled']);
            unset($ownership['id'], $ownership['name'], $ownership['relay'], $ownership['registered']);
            $node->relay = $relayId;
            if ($profile['name'] === $profile['relay']) {
                $node->name = $relayId;
            }
            $node->ownership = json_encode($ownership, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
            $health = Firewall::health();
            unset($health[$id]);
            Policy::writeState('health.json', json_encode($health, JSON_THROW_ON_ERROR));
            return ['id' => $id, 'added' => $ownership, 'reload' => true];
        });
        return ['profile' => $result['id'], 'message' => 'Mullvad server switched. The router kept its device registration.'];
    }

    private function relay(Mullvad $mullvad, string $relayId): array
    {
        foreach ($mullvad->relays()['relays'] as $candidate) {
            if ($candidate['id'] === $relayId && $candidate['active']) {
                return $candidate;
            }
        }
        throw new \DomainException('Choose a currently available Mullvad WireGuard relay.');
    }

    public function mystBeginAuthAction()
    {
        return $this->respond(fn () => Operations::exclusive(
            fn () => (new MystVpn($this->requireProviderUser()))->beginAuth()
        ), true, true, true);
    }

    public function mystPollAuthAction()
    {
        return $this->respond(fn () => Operations::exclusive(
            fn () => (new MystVpn($this->requireProviderUser()))->pollAuth()
        ), true, true, true);
    }

    public function mystLocationsAction()
    {
        return $this->respond(fn () => Operations::exclusive(
            fn () => (new MystVpn($this->requireProviderUser()))->locations(
                $this->input('ipType', 16, 'hosting'), $this->flag('refresh')
            )
        ), true, true, true);
    }

    public function addMystExitAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $model = new BlankVpn();
            $id = $this->input('server', 256);
            $useIsolated = false;
            foreach (Policy::routes($model) as $route) {
                if (($route['provider'] ?? '') === 'mysterium' && ($route['providerLocation'] ?? '') === $id) {
                    throw new \DomainException('This Mysterium location is already saved. Choose another location.');
                }
                $useIsolated = $useIsolated || ($route['provider'] ?? '') === 'mysterium';
            }
            foreach (ProxyCatalog::managedMysterium() as $node) {
                if ($node['providerLocation'] === $id) {
                    throw new \DomainException('This Mysterium location is already saved. Choose another location.');
                }
                $useIsolated = true;
            }
            $myst = new MystVpn($this->requireProviderUser());
            $locations = $myst->locations($this->input('ipType', 16, 'hosting'))['locations'];
            $location = array_column($locations, null, 'id')[$id] ?? null;
            if ($location === null) {
                throw new \DomainException('Choose an available Mysterium VPN location.');
            }
            $name = $this->name($location['name']);
            if ($useIsolated) {
                ProxyRuntime::preflight('mihomo');
            } else {
                WireGuard::preflight();
            }
            $dns = trim($this->input('dns', 64));
            return $this->addTestedMystExit($myst, $location, $name, $dns, $useIsolated);
        }), true, true, true);
    }

    /** Called under the operations lock after checking for duplicate locations. */
    private function addTestedMystExit(MystVpn $myst, array $location, string $name, string $dns, bool $useIsolated): array
    {
        $id = $location['id'];
        $config = $myst->provision($location['countryCode'], $location['ipType'], $location['region'], $dns);
        $receipt = $config['provisionReceipt'];
        $savedId = null;
        $pre = null;
        try {
            if (!SmartRouting::canResolve($config)) {
                throw new \DomainException('This Mysterium configuration did not provide IPv4 DNS. Enter an IPv4 DNS resolver and try again.');
            }
            WireGuard::preflight($config['ipv4']);
            $tools = ProxyRuntime::capabilities();
            // Keep the first native WireGuard profile available on installations
            // without the optional proxy cores. Never invent a pass in that case.
            if ($useIsolated || (!empty($tools['mihomo']) && !empty($tools['tun2socks']))) {
                $node = VpnProviders::mysteriumProxyNode($config, $id, $name);
                $pre = ProxyRuntime::testMysteriumCandidate($node);
                self::requireMystPass($pre, 'before saving');
            }
            if ($useIsolated) {
                $saved = ProxyCatalog::saveManagedMysterium($node);
                if ($saved['id'] !== $node['id']) {
                    throw new \DomainException('This Mysterium location is already saved.');
                }
                $savedId = $saved['id'];
                // Re-read the saved configuration and start a different process.
                $post = ProxyRuntime::testNode($savedId);
                self::requireMystPass($post, 'after saving');
                $result = ['profile' => 'proxy-' . $savedId, 'postTest' => $post];
            } else {
                $dnsPort = Resolver::freePort(Policy::routes(new BlankVpn()));
                $identity = $config;
                $identity['publicKey'] = $config['identityPublicKey'];
                $config['name'] = $location['name'];
                $result = $this->addProfile($name, '', $identity, $config, $dnsPort, 'mysterium', $id);
            }
        } catch (\Throwable $failure) {
            $removalFailed = false;
            if ($savedId !== null) {
                // Only the node created while we held this lock can be removed.
                try {
                    ProxyCatalog::removeManagedMysterium($savedId);
                } catch (\Throwable) {
                    $removalFailed = true;
                }
            }
            try {
                $myst->cancelProvision($receipt);
            } catch (\Throwable) {
                syslog(LOG_WARNING, 'Blank VPN could not release a failed Mysterium trial.');
            }
            if ($removalFailed) {
                throw new \DomainException('Mysterium failed its saved test and Blank VPN could not remove the failed entry. Remove it before retrying.');
            }
            throw $failure;
        }
        $result['preTest'] = $pre;
        $result['message'] = $pre === null ? 'Mysterium passed the saved tunnel test.'
            : sprintf('Mysterium passed both tests. Before saving %d ms, after saving %d ms.',
                $pre['milliseconds'], $result['postTest']['milliseconds']);
        if ($pre === null) {
            $result['warning'] = 'Install Mihomo and tun2socks to also test before saving.';
        }
        try {
            $myst->completeProvision($receipt);
        } catch (\Throwable) {
            $result['warning'] = trim(($result['warning'] ?? '') . ' Could not clear the temporary Mysterium setup record.');
        }
        return $result;
    }

    private static function requireMystPass(array $probe, string $stage): void
    {
        if (($probe['reachable'] ?? null) !== true) {
            throw new \DomainException('Mysterium did not pass the test ' . $stage . '. '
                . ($probe['detail'] ?? 'The connection could not be verified.'));
        }
    }

    public function protonServersAction()
    {
        return $this->respond(function () {
            $servers = (new VpnProviders())->protonServers($this->input('tier', 8, 'free'));
            $choices = [];
            foreach ($servers as $id => $server) {
                $choices[] = ['id' => $id, 'name' => $server['name'], 'country' => $server['country'], 'city' => $server['city']];
            }
            return ['servers' => $choices];
        }, true, true, true);
    }

    public function switchProtonServerAction()
    {
        return $this->respond(fn () => $this->updateProtonProfile(null), true, true, true);
    }

    public function replaceProtonProfileAction()
    {
        return $this->respond(function () {
            $config = (new Mullvad())->parseConfig($this->input('config', 16384), trim($this->input('dns', 128)), true);
            return $this->updateProtonProfile($config);
        }, true, true, true);
    }

    private function requireImportedProtonGateway(): void
    {
        if ($this->input('server', 128, 'original') !== 'original') {
            throw new \DomainException('Download a WireGuard configuration for the new Proton server and upload it. Proton router keys cannot be moved between servers.');
        }
    }

    private function allocateProton(BlankVpn $model, array $config, array $previous = []): array
    {
        if (!empty($config['presharedKey'])) {
            throw new \DomainException('Choose a Proton-issued configuration without a preshared key.');
        }
        return ProtonTunnels::allocate($config, WireGuard::tunnelNetworks($previous['instance'] ?? ''),
            Policy::localNetworks(Policy::settings($model)), trim($this->input('dns', 128)) !== '',
            $this->flag('ipv4Only'), $previous['address'] ?? '');
    }

    private function updateProtonProfile(?array $config): array
    {
        $id = $this->input('profile', 64);
        $this->requireImportedProtonGateway();
        return Operations::exclusive(function () use ($id, $config) {
            $result = Operations::change(function (BlankVpn $model) use ($id, $config) {
                $profile = Policy::profiles($model)[$id] ?? null;
                if (($profile['provider'] ?? '') !== 'proton' || $profile['relay'] !== '') {
                    throw new \DomainException('Choose a Proton VPN WireGuard profile imported in Blank VPN & Proxy.');
                }
                if ($config === null) {
                    $original = $profile['protonOriginalPeer'] ??
                        ['ipv4' => $profile['endpoint'], 'port' => $profile['port'], 'publicKey' => $profile['peerKey']];
                    $updated = WireGuard::retarget($profile, $original);
                } else {
                    $config = $this->allocateProton($model, $config, $profile);
                    $original = array_intersect_key($config, array_flip(['host', 'port', 'publicKey']));
                    $updated = WireGuard::replaceProton($profile, $config, $original);
                }
                $changed = $profile !== $updated;
                unset($updated['protonOriginalPeer'], $updated['providerLocation'], $updated['providerServer']);
                $ownership = array_diff_key($updated, array_flip(['id', 'name', 'relay']));
                $model->profiles->profile->getChild($id)->ownership = json_encode($ownership, JSON_THROW_ON_ERROR);
                return $changed && empty($profile['disabled'])
                    ? ['added' => $ownership, 'reload' => true, 'peerChanged' => true]
                    : ['peerChanged' => $changed];
            });
            if ($result['peerChanged']) {
                $this->clearPeerProbe($id);
            }
            return ['profile' => $id, 'message' => $config !== null ? 'Proton VPN credentials updated.'
                : 'Original Proton VPN server restored.'];
        });
    }

    public function ivpnLoginAction()
    {
        return $this->respond(fn () => Operations::exclusive(
            fn () => (new Ivpn($this->requireProviderUser()))->login(
                trim($this->input('account', 64)), trim($this->input('confirmation', 16))
            )
        ), true, true, true);
    }

    public function ivpnServersAction()
    {
        return $this->respond(function () {
            $ivpn = new Ivpn($this->requireProviderUser());
            $status = $ivpn->authStatus(true);
            if (empty($status['authenticated'])) {
                throw new \DomainException($status['message'] ?? 'Sign in to IVPN before choosing a server.');
            }
            $servers = $ivpn->servers(trim($this->input('country', 8)));
            $choices = [];
            foreach ($servers as $id => $server) {
                $choices[] = ['id' => $id, 'name' => $server['name']];
            }
            return ['servers' => $choices];
        }, true, true, true);
    }

    public function addIvpnExitAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $id = $this->input('server', 96);
            $model = new BlankVpn();
            foreach (Policy::profiles($model) as $profile) {
                if (($profile['provider'] ?? '') !== 'ivpn' || empty($profile['providerLocation'])) {
                    continue;
                }
                if ($profile['providerLocation'] === $id) {
                    return ['profile' => $profile['id'], 'message' => 'This IVPN server is already added.'];
                }
                throw new \DomainException('Remove the existing account-based IVPN tunnel before adding a different IVPN server.');
            }
            $ivpn = new Ivpn($this->requireProviderUser());
            $dnsPort = Resolver::freePort(Policy::routes($model));
            WireGuard::preflight();
            [$identity, $relay] = $ivpn->configuration($id, trim($this->input('country', 8)));
            return $this->addProfile($this->name($relay['name']), '', $identity, $relay, $dnsPort, 'ivpn', $id);
        }), true, true, true);
    }

    public function providerLoginAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $provider = VpnProviders::validate($this->input('provider', 32), true);
            $user = $this->requireProviderUser();
            $credentials = [
                'username' => trim($this->input('username', 32)),
                'secret' => $provider === 'pia' ? $this->input('secret', 512) : trim($this->input('secret', 512))
            ];
            $providers = new VpnProviders();
            $providers->authenticate($provider, $credentials);
            $providers->save($provider, $user, $credentials);
            return ['saved' => true];
        }), true, true, true);
    }

    public function providerLogoutAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $provider = $this->input('provider', 32);
            $user = $this->requireProviderUser();
            if ($provider === 'mysterium') {
                (new MystVpn($user))->logout();
            } elseif ($provider === 'ivpn') {
                foreach (Policy::profiles(new BlankVpn()) as $profile) {
                    if (($profile['provider'] ?? '') === 'ivpn' && !empty($profile['providerLocation'])) {
                        throw new \DomainException('Remove the account-based IVPN tunnel before signing out to keep its active connection intact.');
                    }
                }
                (new Ivpn($user))->logout();
            } else {
                (new VpnProviders())->save(VpnProviders::validate($provider, true), $user, null);
            }
            return [];
        }), true, true, true);
    }

    private function requireProviderUser(): string
    {
        $user = $this->accountUser();
        if ($user === null) {
            throw new \DomainException('Sign in to the OPNsense WebGUI over HTTPS to manage VPN accounts.');
        }
        return $user;
    }

    private function providerAccount(VpnProviders $providers, string $provider): array
    {
        $credentials = $providers->saved($provider, $this->requireProviderUser());
        if ($credentials === null) {
            throw new \DomainException('Sign in and save your login before choosing a server.');
        }
        return $providers->authenticate($provider, $credentials);
    }

    public function providerServersAction()
    {
        return $this->respond(function () {
            $provider = VpnProviders::validate($this->input('provider', 32), true);
            $providers = new VpnProviders();
            $servers = $providers->servers($provider, $this->providerAccount($providers, $provider),
                trim($this->input('country', 8)));
            $choices = [];
            foreach ($servers as $id => $server) {
                $choices[] = ['id' => $id, 'name' => $server['name']];
            }
            return ['servers' => $choices];
        }, true, true, true);
    }

    public function addProviderExitAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $provider = VpnProviders::validate($this->input('provider', 32), true);
            $id = $this->input('server', 96);
            $model = new BlankVpn();
            $useNordRuntime = false;
            foreach (Policy::profiles($model) as $profile) {
                if (($profile['provider'] ?? '') !== $provider) {
                    continue;
                }
                if (($profile['providerLocation'] ?? '') === $id) {
                    return ['profile' => $profile['id'], 'message' => 'This server is already added.'];
                }
                $useNordRuntime = $provider === 'nord';
            }
            if ($provider === 'nord') {
                $nodes = ProxyCatalog::managedNord();
                foreach ($nodes as $node) {
                    if ($node['providerLocation'] === $id) {
                        $route = array_column(ProxyRuntime::routes($model), null, 'node')[$node['id']] ?? [];
                        return ['profile' => $route['id'] ?? 'proxy-' . $node['id'], 'message' => 'This NordVPN server is already added.'];
                    }
                }
                $useNordRuntime = $useNordRuntime || $nodes !== [];
            }
            $providers = new VpnProviders();
            $auth = $this->providerAccount($providers, $provider);
            $servers = $providers->servers($provider, $auth, trim($this->input('country', 8)));
            $server = $servers[$id] ?? null;
            if ($server === null) {
                throw new \DomainException('Refresh the provider server list and choose an available server.');
            }
            $name = $this->name($server['name']);
            if ($useNordRuntime) {
                ProxyRuntime::preflight('mihomo');
                WireGuard::preflight($server['ipv4']);
                [$identity, $relay] = $providers->configuration($provider, $auth, $id, $server);
                $node = VpnProviders::nordProxyNode($identity, $relay, $id);
                $node['name'] = $name;
                $node['customName'] = true;
                $saved = ProxyCatalog::saveManagedNord($node);
                return ['profile' => 'proxy-' . $saved['id']];
            }
            $dnsPort = Resolver::freePort(Policy::routes($model));
            WireGuard::preflight($server['ipv4'] ?? null);
            [$identity, $relay] = $providers->configuration($provider, $auth, $id, $server);
            return $this->addProfile($name, '', $identity, $relay, $dnsPort, $provider, $id);
        }), true, true, true);
    }

    public function importProfileAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            WireGuard::preflight();
            $mullvad = new Mullvad();
            $provider = VpnProviders::validate($this->input('provider', 32, 'other'));
            $config = $mullvad->parseConfig($this->input('config', 16384), trim($this->input('dns', 128)),
                $provider === 'proton');
            $identity = $config;
            $identity['publicKey'] = $mullvad->derivePublicKey($config['privateKey']);
            $dnsPort = Resolver::freePort(Policy::routes(new BlankVpn()));
            $location = '';
            if ($provider === 'proton') {
                $this->requireImportedProtonGateway();
            }
            return $this->addProfile($this->name(), '', $identity, $config, $dnsPort, $provider, $location);
        }), true, true, true);
    }

    private function addProfile(
        string $name,
        string $relayId,
        array $identity,
        array $relay,
        int $dnsPort,
        string $provider = '',
        string $location = ''
    ): array {
        $verify = $provider !== 'mysterium' ? null : function (BlankVpn $model, array $result): array {
            $route = Policy::routes($model)[$result['id']];
            $probe = $this->probeExit($model, $route);
            self::requireMystPass($probe, 'after saving');
            return $probe;
        };
        $result = Operations::change(function (BlankVpn $model) use ($name, $relayId, $identity, $relay, $dnsPort, $provider, $location) {
            if ($provider === 'proton') {
                $identity = $this->allocateProton($model, $identity);
            }
            $node = $model->profiles->profile->add();
            $id = (string)$node->getAttribute('uuid');
            $source = explode('/', $identity['address'] ?? '')[0];
            foreach (Policy::localNetworks(Policy::settings($model)) as $network) {
                if (Policy::contains($network, $source)) {
                    throw new \DomainException('This WireGuard IPv4 address overlaps a configured local network.');
                }
            }
            $ownership = WireGuard::create($id, $identity, $relay);
            $ownership['dnsPort'] = $dnsPort;
            if ($provider !== '') {
                $ownership['provider'] = $provider;
            }
            if ($location !== '') {
                $ownership['providerLocation'] = $location;
                $ownership['providerServer'] = $relay['name'];
            }
            if (isset($identity['protonOriginalPeer'])) {
                $ownership['protonOriginalPeer'] = $identity['protonOriginalPeer'];
            }
            if (isset($identity['accountBinding'])) {
                $ownership['accountBinding'] = $identity['accountBinding'];
            }
            $ownership['dns'] = array_values(array_slice($identity['dns'] ?? [], 0, 4));
            $node->name = $name;
            $node->relay = $relayId;
            $node->ownership = json_encode($ownership, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
            return ['id' => $id, 'added' => $ownership, 'reload' => true];
        }, $verify);
        return ['profile' => $result['id']] + array_intersect_key($result, ['postTest' => true]);
    }

    public function addNativeExitAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $name = $this->name();
            $provider = VpnProviders::validate($this->input('provider', 32, 'other'));
            $id = $this->input('gateway', 64);
            $dns = trim($this->input('dns', 64));
            $gateway = NativeVpn::gateways()[$id] ?? null;
            if ($gateway === null || !filter_var($dns, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) ||
                Policy::contains('127.0.0.0/8', $dns) || Policy::contains('224.0.0.0/4', $dns) ||
                in_array($dns, ['0.0.0.0', '255.255.255.255'], true)) {
                throw new \DomainException('Choose a configured tunnel gateway and enter its IPv4 DNS resolver.');
            }
            return Operations::change(function (BlankVpn $model) use ($name, $id, $dns, $gateway, $provider) {
                foreach (Policy::routes($model) as $existing) {
                    if (($existing['interface'] ?? '') === $gateway['interface']) {
                        throw new \DomainException('This tunnel interface already has an exit.');
                    }
                }
                $port = Resolver::freePort(Policy::routes($model));
                $node = $model->nativeRoutes->route->add();
                $node->name = $name;
                $node->provider = $provider;
                $node->gatewayId = $id;
                $node->gatewayName = $gateway['gateway'];
                $node->device = $gateway['interface'];
                $node->logicalInterface = $gateway['logicalInterface'];
                $node->protocol = $gateway['protocol'];
                $node->dns = $dns;
                $node->dnsPort = (string)$port;
                return ['profile' => (string)$node->getAttribute('uuid'), 'reload' => true];
            });
        }), true, true);
    }

    public function addOpenVpnAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $name = $this->name();
            $provider = VpnProviders::validate($this->input('provider', 32, 'openvpn'));
            $mode = $this->input('mode', 8);
            $fields = [
                'host' => $this->input('host', 253), 'port' => $this->input('port', 5),
                'proto' => $this->input('proto', 12), 'dns' => $this->input('dns', 64),
                'username' => $this->input('username', 256), 'password' => $this->input('password', 1024),
                'ca' => $this->input('ca', 32768), 'cert' => $this->input('cert', 32768),
                'key' => $this->input('key', 32768), 'tlsKey' => $this->input('tlsKey', 32768),
                'tlsMode' => $this->input('tlsMode', 8), 'verify' => $this->input('verify', 255),
                'auth' => $this->input('auth', 64), 'cipher' => $this->input('cipher', 64),
                'dataCiphers' => $this->input('dataCiphers', 128), 'mtu' => $this->input('mtu', 5),
                'reneg' => $this->input('reneg', 5),
                'keepaliveInterval' => $this->input('keepaliveInterval', 4),
                'keepaliveTimeout' => $this->input('keepaliveTimeout', 4)
            ];
            $settings = match ($mode) {
                'upload' => OpenVpnConfig::parse($this->input('config', 131072), $fields, $provider),
                'manual' => OpenVpnConfig::manual(OpenVpnConfig::providerDefaults($provider, $fields)),
                default => throw new \DomainException('Choose OpenVPN upload or manual setup.')
            };
            return Operations::change(function (BlankVpn $model) use ($name, $provider, $settings) {
                $created = OpenVpnTunnel::create($settings, $name);
                $port = Resolver::freePort(Policy::routes($model));
                $node = $model->nativeRoutes->route->add();
                $node->name = $name;
                $node->provider = $provider;
                $node->gatewayId = $created['gatewayId'];
                $node->gatewayName = $created['gatewayName'];
                $node->logicalInterface = $created['logical'];
                $node->device = $created['device'];
                $node->protocol = 'OpenVPN';
                $node->dns = $settings['dns'];
                $node->dnsPort = (string)$port;
                $node->managedInstance = $created['instanceId'];
                $node->managedCa = $created['caRef'];
                $node->managedCert = $created['certRef'];
                $node->managedTlsKey = $created['tlsId'];
                $node->managedOwner = $created['owner'];
                return ['profile' => (string)$node->getAttribute('uuid'), 'openVpnChanged' => true, 'reload' => true];
            });
        }), true, true, true);
    }

    public function renameProfileAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $id = $this->input('id', 64);
            $name = $this->name();
            return Operations::change(function (BlankVpn $model) use ($id, $name) {
                $route = Policy::profiles($model)[$id] ?? NativeVpn::routes($model)[$id] ?? null;
                if ($route === null) {
                    throw new \DomainException('This VPN exit is no longer saved.');
                }
                $node = ($route['kind'] ?? '') === 'native'
                    ? $model->nativeRoutes->route->getChild($id)
                    : $model->profiles->profile->getChild($id);
                $node->name = $name;
                return [];
            });
        }), true, true);
    }

    public function renameProxyNodeAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            ProxyCatalog::renameNode($this->input('id', 64), $this->input('name', 256));
            return [];
        }), true, true);
    }

    public function setProxyDnsModeAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            ProxyCatalog::setDnsMode($this->input('id', 64), $this->input('mode', 16),
                $this->input('custom', 256));
            ProxyRuntime::reconcile(new BlankVpn());
            return [];
        }), true, true);
    }

    public function setMullvadPortAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $id = $this->input('id', 64);
            $port = $this->mullvadPort();
            $result = Operations::change(function (BlankVpn $model) use ($id, $port) {
                $profile = Policy::profiles($model)[$id] ?? null;
                if ($profile === null || $profile['relay'] === '') {
                    throw new \DomainException('Choose a saved Mullvad server.');
                }
                if ((int)($profile['port'] ?? 0) === $port) {
                    return [];
                }
                $updated = WireGuard::setMullvadPort($profile, $port);
                $ownership = array_diff_key($updated, array_flip(['id', 'name', 'relay']));
                $ownership['portChangedAt'] = time();
                $model->profiles->profile->getChild($id)->ownership = json_encode($ownership, JSON_THROW_ON_ERROR);

                // A disabled exit is applied when the user enables it again.
                // The Operations transaction verifies the port on an active peer.
                return empty($profile['disabled'])
                    ? ['changed' => true, 'added' => $ownership, 'reload' => true]
                    : ['changed' => true];
            });
            if (!empty($result['changed'])) {
                $this->clearPeerProbe($id);
            }
            return ['port' => $port];
        }), true, true);
    }

    private function clearPeerProbe(string $id): void
    {
        $health = Firewall::health();
        if (isset($health[$id])) {
            // An existing outage remains blocked until a fresh probe succeeds.
            if (($health[$id]['reachable'] ?? null) === false) {
                $health[$id] = ['reachable' => false, 'failures' => 2];
            } else {
                unset($health[$id]);
            }
            Policy::writeState('health.json', json_encode($health, JSON_THROW_ON_ERROR));
        }
    }

    public function restoreMullvadDeviceAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $id = $this->input('id', 64);
            $model = new BlankVpn();
            $profile = Policy::profiles($model)[$id] ?? null;
            if ($profile === null || $profile['relay'] === '') {
                throw new \DomainException('Choose a saved Mullvad server.');
            }
            // Validate native ownership before asking Mullvad to create a remote device.
            WireGuard::ownedPrivateKey($profile);
            $mullvad = new Mullvad();
            $token = $this->requireMullvadToken($mullvad);
            $matched = $mullvad->routerProfiles($token, [$id => $profile])[$id] ?? null;
            if ($matched === null) {
                throw new \DomainException('This tunnel belongs to a different Mullvad account.');
            }
            $device = $mullvad->restoreDeviceWithToken($token, $matched);
            if ($profile['identity'] === $device['id'] && $profile['address'] === $device['address'] &&
                $profile['address6'] === $device['address6']) {
                return ['profile' => $id, 'message' => 'This Mullvad device is already registered.'];
            }
            Operations::change(function (BlankVpn $model) use ($id, $profile, $device) {
                $current = Policy::profiles($model)[$id] ?? null;
                if ($current === null || !hash_equals($profile['identityKey'], $current['identityKey'])) {
                    throw new \RuntimeException('The saved Mullvad tunnel changed during restoration. Retry.');
                }
                $source = explode('/', $device['address'], 2)[0];
                foreach (Policy::localNetworks(Policy::settings($model)) as $network) {
                    if (Policy::contains($network, $source)) {
                        throw new \DomainException('Mullvad assigned an address overlapping a configured local network.');
                    }
                }
                $updated = WireGuard::restoreMullvadDevice($current, $device);
                $ownership = array_diff_key($updated, array_flip(['id', 'name', 'relay']));
                $model->profiles->profile->getChild($id)->ownership =
                    json_encode($ownership, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
                $health = Firewall::health();
                unset($health[$id]);
                Policy::writeState('health.json', json_encode($health, JSON_THROW_ON_ERROR));
                return empty($current['disabled'])
                    ? ['added' => $ownership, 'reload' => true]
                    : ['reload' => true];
            });
            return ['profile' => $id, 'message' => 'Mullvad device restored. Test this server again.'];
        }), true, true, true);
    }

    private function mullvadPort(?int $default = null): int
    {
        $port = $this->request->getPost('port', null, $default);
        foreach (Mullvad::WIREGUARD_PORTS as $allowed) {
            if ($port === $allowed || $port === (string)$allowed) {
                return $allowed;
            }
        }
        throw new \DomainException('Choose a supported Mullvad WireGuard UDP port.');
    }

    public function setMullvadEnabledAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $this->setMullvadTunnelEnabled($this->input('id', 64), $this->flag('enabled'));
            return [];
        }), true, true);
    }

    private function setMullvadTunnelEnabled(string $id, bool $enabled): void
    {
        Operations::change(function (BlankVpn $model) use ($id, $enabled) {
            $profile = Policy::profiles($model)[$id] ?? null;
            if ($profile === null || $profile['relay'] === '') {
                throw new \DomainException('Choose a saved Mullvad server.');
            }
            if ($enabled === empty($profile['disabled'])) {
                return [];
            }
            if (!$enabled) {
                $this->requireUnusedByRouting($model, $id);
                foreach (Policy::assignments($model) as $row) {
                    if (in_array($id, [$row['profile'], $row['backup']], true)) {
                        throw new \DomainException('Remove this server from device rules before disabling it.');
                    }
                }
            }
            WireGuard::setEnabled($profile, $enabled);
            $ownership = array_diff_key($profile, array_flip(['id', 'name', 'relay']));
            $ownership['disabled'] = !$enabled;
            $model->profiles->profile->getChild($id)->ownership = json_encode($ownership, JSON_THROW_ON_ERROR);
            return [$enabled ? 'added' : 'removed' => $ownership, 'reload' => true];
        });
    }

    public function removeManagedNordAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $id = $this->input('id', 64);
            if (!isset(ProxyCatalog::managedNord()[$id])) {
                throw new \DomainException('This NordVPN server is no longer saved.');
            }
            $route = array_column(ProxyRuntime::routes(new BlankVpn()), null, 'node')[$id] ?? null;
            if ($route !== null) {
                Operations::change(function (BlankVpn $model) use ($route) {
                    $profileId = $route['id'];
                    $this->requireUnusedByRouting($model, $profileId);
                    foreach (Policy::assignments($model) as $row) {
                        if (in_array($profileId, [$row['profile'], $row['backup']], true)) {
                            throw new \DomainException('Remove this server from device rules before deleting it.');
                        }
                    }
                    $model->proxyRoutes->route->del($profileId);
                    return ['reload' => Policy::anyEnabled(Policy::settings($model))];
                });
            }
            ProxyCatalog::removeManagedNord($id);
            return [];
        }), true, true);
    }

    public function removeManagedMysteriumAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $id = $this->input('id', 64);
            if (!isset(ProxyCatalog::managedMysterium()[$id])) {
                throw new \DomainException('This Mysterium server is no longer saved.');
            }
            $route = array_column(ProxyRuntime::routes(new BlankVpn()), null, 'node')[$id] ?? null;
            if ($route !== null) {
                Operations::change(function (BlankVpn $model) use ($route) {
                    $profileId = $route['id'];
                    $this->requireUnusedByRouting($model, $profileId);
                    foreach (Policy::assignments($model) as $row) {
                        if (in_array($profileId, [$row['profile'], $row['backup']], true)) {
                            throw new \DomainException('Remove this server from device rules before deleting it.');
                        }
                    }
                    $model->proxyRoutes->route->del($profileId);
                    return ['reload' => Policy::anyEnabled(Policy::settings($model))];
                });
            }
            ProxyCatalog::removeManagedMysterium($id);
            return [];
        }), true, true);
    }

    public function removeProfileAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $id = $this->input('id', 64);
            Operations::change(function (BlankVpn $model) use ($id) {
                $profile = Policy::routes($model)[$id] ?? null;
                if ($profile === null) {
                    throw new \DomainException('This VPN profile no longer exists.');
                }
                foreach (Policy::assignments($model) as $assignment) {
                    if ($assignment['profile'] === $id || $assignment['backup'] === $id) {
                        throw new \DomainException('Remove this profile from every device policy before deleting it.');
                    }
                }
                $this->requireUnusedByRouting($model, $id);
                if (($profile['kind'] ?? '') === 'proxy') {
                    $model->proxyRoutes->route->del($id);
                    return ['reload' => Policy::anyEnabled(Policy::settings($model))];
                }
                if (($profile['kind'] ?? '') === 'native') {
                    if (!empty($profile['managedInstance'])) {
                        OpenVpnTunnel::remove($profile);
                    }
                    $model->nativeRoutes->route->del($id);
                    return ['reload' => true, 'openVpnChanged' => !empty($profile['managedInstance'])];
                }
                if ($profile['relay'] !== '' && !empty($profile['accountBinding'])) {
                    (new Mullvad())->rememberRouterKey($profile['accountBinding'], WireGuard::ownedPrivateKey($profile));
                }
                WireGuard::remove($profile);
                $model->profiles->profile->del($id);
                return ['removed' => $profile, 'reload' => true];
            });
            return [];
        }), true, true);
    }

    public function removeProfilesAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $selection = $this->removalSelection(true);
            $ids = $selection['profiles'];
            $nodes = $selection['nodes'];
            Operations::change(function (BlankVpn $model) use ($ids, $nodes) {
                $routes = Policy::routes($model);
                $selected = [];
                foreach ($ids as $id) {
                    $route = $routes[$id] ?? null;
                    if ($route === null || ($route['kind'] ?? '') === 'proxy') {
                        throw new \DomainException('A selected VPN server is no longer saved. Refresh the list and try again.');
                    }
                    $selected[$id] = $route;
                }
                $catalogRemoval = $nodes === [] ? null : ProxyCatalog::prepareRemoval($nodes, [], true);
                foreach (ProxyRuntime::routes($model) as $id => $route) {
                    if (in_array($route['node'], $nodes, true)) {
                        $selected[$id] = $route;
                    }
                }

                // Validate the whole selection, including disabled policies and
                // native interface references, before staging any deletion.
                $assignments = Policy::assignments($model);
                $keys = [];
                foreach ($selected as $id => $profile) {
                    foreach ($assignments as $assignment) {
                        if (in_array($id, [$assignment['profile'], $assignment['backup']], true)) {
                            throw new \DomainException('Remove the selected servers from every device policy before deleting them.');
                        }
                    }
                    $this->requireUnusedByRouting($model, $id);
                    if (!in_array($profile['kind'] ?? '', ['native', 'proxy'], true)) {
                        WireGuard::validateRemoval($profile);
                        if ($profile['relay'] !== '' && !empty($profile['accountBinding'])) {
                            $keys[$id] = WireGuard::ownedPrivateKey($profile);
                        }
                    }
                    if (($profile['kind'] ?? '') === 'native' && !empty($profile['managedInstance'])) {
                        OpenVpnTunnel::validateRemoval($profile);
                    }
                }
                $removedProfiles = [];
                $reload = false;
                $openVpnChanged = false;
                foreach ($selected as $id => $profile) {
                    if (($profile['kind'] ?? '') === 'proxy') {
                        $model->proxyRoutes->route->del($id);
                        $reload = $reload || Policy::anyEnabled(Policy::settings($model));
                    } elseif (($profile['kind'] ?? '') === 'native') {
                        if (!empty($profile['managedInstance'])) {
                            OpenVpnTunnel::remove($profile);
                            $openVpnChanged = true;
                        }
                        $model->nativeRoutes->route->del($id);
                        $reload = true;
                    } else {
                        if (isset($keys[$id])) {
                            (new Mullvad())->rememberRouterKey($profile['accountBinding'], $keys[$id]);
                        }
                        WireGuard::remove($profile);
                        $model->profiles->profile->del($id);
                        $removedProfiles[] = $profile;
                        $reload = true;
                    }
                }
                return compact('removedProfiles', 'reload', 'openVpnChanged') +
                    ($catalogRemoval === null ? [] : ['catalogRemoval' => $catalogRemoval]);
            });
            return ['removed' => count($ids) + count($nodes)];
        }), true, true);
    }

    public function settingsAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $enabled = $this->flag('enabled');
            $interfaces = $this->listInput('interfaces');
            $strict = $this->listInput('strictInterfaces');
            $smart = $this->listInput('smartInterfaces');
            $current = Policy::settings(new BlankVpn());
            $tailscale = $this->request->hasPost('tailscaleInterfaces')
                ? $this->listInput('tailscaleInterfaces') : $current['tailscaleInterfaces'];
            $assignedOnly = $this->flag('smartAssignedOnly');
            $local = $this->listInput('localNetworks');
            $coverage = $this->input('coverage', 12, $current['coverage']);
            $networkMode = $this->input('networkMode', 12, $current['networkMode']);
            $networkProfile = $this->input('networkProfile', 80, $current['networkProfile']);
            $networkBackupProfile = $this->input('networkBackupProfile', 80, $current['networkBackupProfile']);
            $networkKillSwitch = $this->request->hasPost('networkKillSwitch')
                ? ($this->flag('networkKillSwitch') ? '1' : '0') : null;
            if ($networkMode === 'multi') {
                if ($networkKillSwitch === '1') {
                    throw new \DomainException('Choose a base server before enabling the Kill Switch for Multi-Path.');
                }
                $networkKillSwitch = '0';
            }
            if (!in_array($coverage, ['network', 'device'], true) ||
                !Policy::validNetworkMode($networkMode)) {
                throw new \DomainException('Choose a coverage scope and routing mode.');
            }
            if ($coverage !== 'network' || !Policy::usesBase($networkMode)) {
                $networkProfile = '';
                $networkBackupProfile = '';
            }
            $interfaces = array_values(array_unique([...$interfaces, ...$tailscale]));
            if (array_diff($interfaces, array_keys(Policy::availableInterfaces())) ||
                array_diff($strict, $interfaces) || array_diff($smart, $interfaces)) {
                throw new \DomainException('Choose assigned LAN or VLAN interfaces for Multi-Path and device rules.');
            }
            $this->validateTransitInterfaces($tailscale, $interfaces, $strict);
            if (array_intersect($strict, $smart)) {
                throw new \DomainException('Use Multi-Path on a selected interface with normal internet as its default.');
            }
            if ($enabled && array_diff($interfaces, $tailscale) === []) {
                throw new \DomainException('Choose a LAN or VLAN for Blank VPN & Proxy to manage.');
            }
            if ($enabled) {
                Policy::segmentNetworks($strict);
                if (!Firewall::dnsRedirectionAvailable()) {
                    throw new \DomainException('OPNsense automatic NAT reflection for port forwards conflicts with Blank VPN & Proxy DNS redirection.');
                }
            }
            $networks = [];
            foreach ($local as $network) {
                $canonical = Policy::cidr($network);
                if ($canonical === null) {
                    throw new \DomainException('Enter local exclusions as IPv4 or IPv6 CIDRs with a specific prefix.');
                }
                $networks[] = $canonical;
            }
            Operations::change(function (BlankVpn $model) use (
                $enabled, $interfaces, $strict, $smart, $tailscale, $assignedOnly, $networks,
                $coverage, $networkMode, $networkProfile, $networkBackupProfile, $networkKillSwitch
            ) {
                $before = Policy::settings($model);
                if ($enabled && $coverage === 'device' && $before['defaultMode'] !== 'disabled' &&
                    $strict !== []) {
                    throw new \DomainException('Turn off strict interface rules before using Default Connection.');
                }
                $route = [];
                if ($coverage === 'network') {
                    $segments = array_values(array_diff($interfaces, $tailscale));
                    if ($enabled && $networkMode !== 'disabled') {
                        if ($segments === []) {
                            throw new \DomainException('Choose a LAN or VLAN for Whole-Network coverage.');
                        }
                        Policy::segmentNetworks($segments);
                    }
                    if ($enabled && Policy::usesBase($networkMode)) {
                        if ((TorService::choiceIncludesTor($model, $networkProfile) ||
                            TorService::choiceIncludesTor($model, $networkBackupProfile)) &&
                            ($networkKillSwitch ?? ($before['networkKillSwitch'] ? '1' : '0')) === '0') {
                            throw new \DomainException('Tor routing requires the Whole-Network Kill Switch. Turn it on before saving.');
                        }
                        $networkProfile = $this->resolveProxyChoice($model, $networkProfile);
                        $route = Policy::routes($model)[$networkProfile] ?? [];
                        if ($route === [] || !SmartRouting::canResolve($route) || !self::routeConfigured($route)) {
                            throw new \DomainException('Choose a configured VPN tunnel or an enabled proxy with DNS for Whole-Network coverage.');
                        }
                        if ($networkBackupProfile !== '') {
                            $networkBackupProfile = $this->resolveProxyChoice($model, $networkBackupProfile);
                            $backup = Policy::routes($model)[$networkBackupProfile] ?? [];
                            if ($networkBackupProfile === $networkProfile || $backup === [] ||
                                !SmartRouting::canResolve($backup) || !self::routeConfigured($backup)) {
                                throw new \DomainException('Choose a different configured server for Whole-Network backup.');
                            }
                        }
                    }
                }
                $reset = [];
                $assignments = Policy::routingAssignments(Policy::assignments($model), new Diagnostics());
                foreach ($assignments as $row) {
                    if (Policy::assignmentScope($row) === 'local' && !in_array($row['interface'], $interfaces, true)) {
                        throw new \DomainException('Remove saved assignments before removing their managed interface.');
                    }
                    $mode = Policy::mode($row);
                    if (Policy::assignmentScope($row) === 'local' && in_array($row['interface'], $tailscale, true)) {
                        throw new \DomainException('Remove saved Local device rules before assigning their interface to Tailscale.');
                    }
                    if (($row['kind'] ?? '') === 'tailnet' && $row['interface'] !== Policy::TAILSCALE_DEVICE &&
                        !in_array($row['interface'], $tailscale, true)) {
                        throw new \DomainException('Remove the saved Tailscale assignments before removing their transit interface.');
                    }
                    if ($mode === 'multi' && in_array($row['interface'], $strict, true)) {
                        throw new \DomainException('Remove Multi-Path device rules before enabling Block devices without a rule on their interface.');
                    }
                    if ($enabled && $coverage === 'device' && Policy::assignmentScope($row) === 'local' &&
                        (!$before['enabled'] || $before['coverage'] !== 'device')) {
                        if ($row['ip'] !== '') {
                            $reset[] = $row['ip'];
                        }
                        if (!empty($row['ipv6'])) {
                            $reset[] = $row['ipv6'];
                        }
                    }
                }
                // Freeze the legacy Tailscale default before changing the Local settings it depended on.
                $model->settings->tailnetEnabled = $before['tailnetEnabled'] ? '1' : '0';
                $model->settings->enabled = $enabled ? '1' : '0';
                $model->settings->interfaces = implode(',', $interfaces);
                $model->settings->coverage = $coverage;
                $model->settings->networkMode = $networkMode;
                $model->settings->networkProfile = $networkProfile;
                $model->settings->networkBackupProfile = $networkBackupProfile;
                if ($networkKillSwitch !== null) {
                    $model->settings->networkKillSwitch = $networkKillSwitch;
                }
                $model->settings->strictInterfaces = implode(',', $strict);
                $model->settings->smartInterfaces = implode(',', $smart);
                $model->settings->smartAssignedOnly = $assignedOnly ? '1' : '0';
                $model->settings->tailscaleInterfaces = implode(',', $tailscale);
                $model->settings->localNetworks = implode(',', array_unique($networks));
                $after = Policy::settings($model);
                $oldRouting = Policy::routingSettings($before);
                $newRouting = Policy::routingSettings($after);
                $newStrict = $enabled
                    ? array_diff($newRouting['strictInterfaces'], $before['enabled'] ? $oldRouting['strictInterfaces'] : [])
                    : [];
                $oldNetwork = $before['enabled'] && $before['coverage'] === 'network' && $before['networkMode'] !== 'disabled'
                    ? $oldRouting['interfaces'] : [];
                $newNetwork = $enabled && $coverage === 'network' && $networkMode !== 'disabled'
                    ? $newRouting['interfaces'] : [];
                $networkChanged = $oldNetwork !== $newNetwork || ($newNetwork !== [] &&
                    ($networkMode !== $before['networkMode'] || $networkProfile !== $before['networkProfile'] ||
                        $networkBackupProfile !== $before['networkBackupProfile'] ||
                        $after['networkKillSwitch'] !== $before['networkKillSwitch']));
                $changedNetworkSegments = $networkChanged ? [...$oldNetwork, ...$newNetwork] : [];
                array_push($reset, ...Policy::segmentNetworks(array_values(array_unique($changedNetworkSegments))));
                return [
                    'reload' => $before['enabled'] || $enabled,
                    'resetSegments' => array_values($newStrict),
                    'killSwitchReset' => array_values(array_unique($reset)),
                    'networkProxy' => $newNetwork !== [] && Policy::usesBase($networkMode) &&
                        ($route['kind'] ?? '') === 'proxy' ? $route : null,
                    'networkProxyScope' => $newRouting,
                    'settings' => $after
                ];
            });
            return [];
        }), true, true);
    }

    public function defaultConnectionAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $mode = $this->input('mode', 12);
            $profile = $this->input('profile', 80);
            $backup = $this->input('backup', 80);
            $kill = $this->flag('killSwitch');
            if (!Policy::validNetworkMode($mode)) {
                throw new \DomainException('Choose a default connection mode.');
            }
            if ($mode === 'multi' && $kill) {
                throw new \DomainException('Choose a base server before enabling the Kill Switch for Multi-Path.');
            }
            if (!Policy::usesBase($mode)) {
                $profile = '';
                $backup = '';
                $kill = false;
            }
            $result = Operations::change(function (BlankVpn $model) use ($mode, $profile, $backup, $kill) {
                $settings = Policy::settings($model);
                if ($settings['coverage'] !== 'device') {
                    throw new \DomainException('Choose individual device coverage before setting a default connection.');
                }
                if ($mode !== 'disabled' && $settings['strictInterfaces'] !== []) {
                    throw new \DomainException('Turn off strict interface rules before using Default Connection.');
                }
                if (Policy::usesBase($mode)) {
                    $profile = $this->resolveProxyChoice($model, $profile);
                    $routes = Policy::routes($model);
                    $primary = $routes[$profile] ?? [];
                    if ($primary === [] || !SmartRouting::canResolve($primary) || !self::routeConfigured($primary)) {
                        throw new \DomainException('Choose a configured VPN or proxy with DNS for the default connection.');
                    }
                    if ($backup !== '') {
                        $backup = $this->resolveProxyChoice($model, $backup);
                        $secondary = $routes[$backup] ?? [];
                        if ($backup === $profile || $secondary === [] || !SmartRouting::canResolve($secondary) ||
                            !self::routeConfigured($secondary)) {
                            throw new \DomainException('Choose a different configured backup server.');
                        }
                    }
                    if (!$kill && (TorService::choiceIncludesTor($model, $profile) ||
                        TorService::choiceIncludesTor($model, $backup))) {
                        throw new \DomainException('Tor routing requires the Kill Switch.');
                    }
                }
                $changed = $mode !== $settings['defaultMode'] || $profile !== $settings['defaultProfile'] ||
                    $backup !== $settings['defaultBackupProfile'] || $kill !== $settings['defaultKillSwitch'];
                $model->settings->defaultMode = $mode;
                $model->settings->defaultProfile = $profile;
                $model->settings->defaultBackupProfile = $backup;
                $model->settings->defaultKillSwitch = $kill ? '1' : '0';
                $localInterfaces = array_values(array_diff($settings['interfaces'], $settings['tailscaleInterfaces']));
                return [
                    'reload' => $settings['enabled'] && $changed,
                    'killSwitchReset' => $settings['enabled'] && $changed
                        ? Policy::segmentNetworks($localInterfaces) : []
                ];
            });
            return ['changed' => $result['reload'],
                'message' => 'Default connection saved. Existing device rules keep their own settings.'];
        }), true, true);
    }

    public function disableAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            Operations::change(function (BlankVpn $model) {
                $settings = Policy::settings($model);
                $model->settings->tailnetEnabled = $settings['tailnetEnabled'] ? '1' : '0';
                $model->settings->enabled = '0';
                $rows = Policy::assignments($model, true);
                $scope = Policy::scope($settings, 'local', $rows);
                $devices = Policy::deviceAssignments($scope, $rows);
                $reset = $scope['coverage'] === 'network' && $scope['networkMode'] !== 'disabled'
                    ? Policy::segmentNetworks($scope['interfaces'])
                    : [...array_column($devices, 'ip'), ...array_column($devices, 'ipv6')];
                return ['reload' => $settings['enabled'],
                    'killSwitchReset' => $settings['enabled'] ? array_values(array_filter($reset)) : []];
            });
            return [];
        }), true, true);
    }

    public function tailnetRoutingAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            Operations::change(function (BlankVpn $model) {
                $settings = Policy::settings($model);
                $enabled = $this->flag('enabled');
                $coverage = $this->input('coverage', 12, $settings['tailnetCoverage']);
                $mode = $this->input('networkMode', 12, $settings['tailnetNetworkMode']);
                $profileId = $this->input('networkProfile', 80, $settings['tailnetNetworkProfile']);
                $backupId = $this->input('networkBackupProfile', 80, $settings['tailnetNetworkBackupProfile']);
                $kill = $this->request->hasPost('networkKillSwitch')
                    ? $this->flag('networkKillSwitch') : $settings['tailnetNetworkKillSwitch'];
                if ($mode === 'multi' && $kill) {
                    throw new \DomainException('Choose a base server before enabling the Kill Switch for Multi-Path.');
                }
                if ($mode === 'multi') {
                    $kill = false;
                }
                if (!in_array($coverage, ['network', 'device'], true) || !Policy::validNetworkMode($mode)) {
                    throw new \DomainException('Choose a Tailscale coverage option and routing mode.');
                }
                $rows = Policy::assignments($model, true);
                $old = Policy::scope($settings, 'tailscale', $rows);
                $activeNetwork = $enabled && $coverage === 'network' && $mode !== 'disabled';
                $needsNative = $settings['tailscaleInterfaces'] === [] ||
                    ($coverage === 'network' && Policy::nativeTailnetConfigured()) ||
                    ($coverage === 'device' && in_array(Policy::TAILSCALE_DEVICE, $old['interfaces'], true));
                if ($enabled && ($activeNetwork || $coverage === 'device')) {
                    if ($needsNative) {
                        $diagnostics = new Diagnostics();
                        $setup = $diagnostics->nativeTailnetSetup($diagnostics->tailnetStatus());
                        if (!$setup['ready']) {
                            throw new \DomainException($setup['reason']);
                        }
                    }
                    if (!Firewall::dnsRedirectionAvailable()) {
                        throw new \DomainException('OPNsense automatic NAT reflection conflicts with Blank VPN & Proxy DNS redirection.');
                    }
                }
                $profile = [];
                if ($coverage !== 'network' || !Policy::usesBase($mode)) {
                    $profileId = '';
                    $backupId = '';
                } elseif ($enabled) {
                    if ((TorService::choiceIncludesTor($model, $profileId) ||
                        TorService::choiceIncludesTor($model, $backupId)) && !$kill) {
                        throw new \DomainException('Tor routing requires the Tailscale Kill Switch. Turn it on before saving.');
                    }
                    $profileId = $this->resolveProxyChoice($model, $profileId);
                    $profile = Policy::routes($model)[$profileId] ?? [];
                    if ($profile === [] || !SmartRouting::canResolve($profile) || !self::routeConfigured($profile)) {
                        throw new \DomainException('Choose a configured VPN tunnel or an enabled proxy with DNS for Tailscale.');
                    }
                    if ($backupId !== '') {
                        $backupId = $this->resolveProxyChoice($model, $backupId);
                        $backup = Policy::routes($model)[$backupId] ?? [];
                        if ($backupId === $profileId || $backup === [] || !SmartRouting::canResolve($backup) ||
                            !self::routeConfigured($backup)) {
                            throw new \DomainException('Choose a different configured server for the Tailscale backup.');
                        }
                    }
                }
                $model->settings->tailnetEnabled = $enabled ? '1' : '0';
                $model->settings->tailnetCoverage = $coverage;
                $model->settings->tailnetNetworkMode = $mode;
                $model->settings->tailnetNetworkProfile = $profileId;
                $model->settings->tailnetNetworkBackupProfile = $backupId;
                $model->settings->tailnetNetworkKillSwitch = $kill ? '1' : '0';
                $new = Policy::scope(Policy::settings($model), 'tailscale', $rows);
                $oldNetwork = $old['enabled'] && $old['coverage'] === 'network' && $old['networkMode'] !== 'disabled';
                $changed = $old['enabled'] !== $new['enabled'] || $old['coverage'] !== $coverage ||
                    $old['networkMode'] !== $mode || $old['networkProfile'] !== $profileId ||
                    $old['networkBackupProfile'] !== $backupId ||
                    $old['networkKillSwitch'] !== $kill;
                $activeRows = Policy::deviceAssignments($old, $rows) + Policy::deviceAssignments($new, $rows);
                $reset = !$changed ? [] : ($oldNetwork || $activeNetwork ? [Policy::TAILSCALE_V4, Policy::TAILSCALE_V6] :
                    [...array_column($activeRows, 'ip'), ...array_column($activeRows, 'ipv6')]);
                return [
                    'reload' => $old['enabled'] || $enabled,
                    'killSwitchReset' => array_values(array_unique(array_filter($reset))),
                    'networkProxy' => $activeNetwork && ($profile['kind'] ?? '') === 'proxy' ? $profile : null,
                    'networkProxyScope' => $new
                ];
            });
            return [];
        }), true, true);
    }

    private function validateTransitInterfaces(array $tailscale, array $interfaces, array $strict): void
    {
        if (array_diff($tailscale, $interfaces) || array_intersect($tailscale, $strict) ||
            array_filter($tailscale, static fn (string $interface): bool => !Policy::tailnetInterface($interface))) {
            throw new \DomainException('Choose a dedicated interface enabled in Network for Tailscale traffic.');
        }
    }

    public function assignAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $assignmentId = $this->input('id', 64);
            $ip = $this->input('ip', 45);
            $mac = strtolower($this->input('mac', 17));
            $alternateMac = strtolower(trim($this->input('alternateMac', 17)));
            $kind = $this->input('kind', 12, 'lan');
            $ipv6 = Policy::ipv6Address(trim($this->input('ipv6', 45)));
            $interface = $this->input('interface', 20);
            if ($kind === 'tailnet' && $interface === '') {
                $interface = Policy::TAILSCALE_DEVICE;
            }
            $nativeTailnet = $kind === 'tailnet' && $interface === Policy::TAILSCALE_DEVICE;
            $label = trim($this->input('label', 120));
            $profile = $this->input('profile', 80);
            $backup = $this->input('backup', 80);
            $mode = $this->input('mode', 12, $profile === '' ? 'default' : 'full');
            if (!in_array($mode, ['full', 'multi', 'full_multi', 'disabled', 'blocked', 'default'], true) ||
                !in_array($kind, ['lan', 'tailnet'], true) || (Policy::usesBase($mode) && $profile === '')) {
                throw new \DomainException('Choose a valid routing mode. Select an exit if you use one VPN or proxy.');
            }
            $profile = Policy::usesBase($mode) ? $profile : '';
            $saved = $assignmentId === '' ? null : (Policy::assignments(new BlankVpn())[$assignmentId] ?? null);
            $torrentMode = $this->request->hasPost('torrentMode')
                ? $this->flag('torrentMode') : ($saved['torrentMode'] ?? '0') === '1';
            if ($torrentMode && $mode !== 'full') {
                throw new \DomainException('Torrent Mode requires All traffic to one selected server or group.');
            }
            $killSwitch = $this->request->hasPost('killSwitch')
                ? ($this->flag('killSwitch') ? '1' : '0') : null;
            if ($torrentMode) {
                $killSwitch = '1';
            }
            if ($mode === 'multi') {
                if ($killSwitch === '1') {
                    throw new \DomainException('Choose a base server before enabling the Kill Switch for Multi-Path.');
                }
                $killSwitch = '0';
            }
            $failure = $profile === '' ? 'block' : $this->input('failure', 12, $killSwitch === '0' ? 'wan' : 'block');
            if ($mode === 'full_multi') {
                $killSwitch ??= '1';
                $failure = $killSwitch === '1' ? 'block' : 'wan';
            } elseif ($mode === 'full' && $killSwitch === '1') {
                $failure = 'block';
            } elseif ($mode === 'full' && $killSwitch === '0' && $failure === 'block') {
                $failure = 'wan';
            }
            if (
                !filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) ||
                ($kind === 'lan' && (!Policy::validMac($mac) || !DeviceIdentity::validPair($mac, $alternateMac))) ||
                ($kind === 'tailnet' && $alternateMac !== '') ||
                (!$nativeTailnet && !Policy::interfaceId($interface)) || !Policy::failure($failure) ||
                !preg_match('/^[^\p{C}<>]{0,100}$/uD', $label)
            ) {
                throw new \DomainException('Choose a valid reserved IPv4 device, interface and routing policy.');
            }
            if ($kind === 'tailnet' && (!Policy::tailnetAddress($ip) ||
                (!$nativeTailnet && !Policy::tailnetAddress($ipv6, true)))) {
                throw new \DomainException($nativeTailnet ? 'Enter the iPad or other device’s Tailscale IPv4 address.'
                    : 'Enter both the Tailscale IPv4 and IPv6 addresses for this peer.');
            }
            if ($assignmentId !== '' && ($saved === null || ($saved['kind'] ?? 'lan') !== $kind ||
                $saved['interface'] !== $interface || ($kind === 'lan' ? $saved['mac'] !== $mac : $saved['ip'] !== $ip))) {
                throw new \DomainException('This device rule changed. Refresh and open it again.');
            }
            if ($nativeTailnet) {
                $diagnostics = new Diagnostics();
                $status = $diagnostics->tailnetStatus();
                $setup = $diagnostics->nativeTailnetSetup($status);
                if (!$setup['ready'] && $saved === null) {
                    throw new \DomainException($setup['reason']);
                }
                $peer = $diagnostics->tailnetPeer($ip, $status);
                $ipv6 = $peer['ipv6'][0] ?? ($saved['ipv6'] ?? '');
                if (!Policy::tailnetAddress($ipv6, true)) {
                    throw new \DomainException('OPNsense could not verify this Tailscale peer and both addresses. Open Tailscale on the device, confirm its IPv4 address, and try again.');
                }
                $label = $label !== '' ? $label : ($peer['name'] ?? $saved['label'] ?? '');
            }
            $provider = '';
            $reserveMac = $mac;
            $pendingMac = false;
            $bindMac = $kind === 'lan' && $this->request->hasPost('bindMac')
                ? ($this->flag('bindMac') ? '1' : '0') : null;
            if ($alternateMac !== '' && ($bindMac ?? ($saved['bindMac'] ?? '0')) !== '1') {
                throw new \DomainException('Turn on Follow DHCP reservation by MAC for a device with two LAN MAC addresses.');
            }
            $onDemand = $this->request->hasPost('onDemand')
                ? ($this->flag('onDemand') ? '1' : '0') : null;
            if ($kind === 'lan') {
                $diagnostics = new Diagnostics();
                $reservations = $diagnostics->reservations(true);
                $pair = ['kind' => 'lan', 'interface' => $interface, 'mac' => $mac,
                    'alternateMac' => $alternateMac, 'bindMac' => $bindMac ?? ($saved['bindMac'] ?? '0')];
                if ($alternateMac !== '') {
                    if ($saved === null && !$diagnostics->pairedObserved($interface, $ip, [$mac, $alternateMac])) {
                        throw new \DomainException('Confirm both LAN ports at this IPv4 address in the device list before saving one shared rule.');
                    }
                    $pairAddresses = array_values(array_unique(array_column(array_filter($reservations,
                        static fn (array $row): bool => ($row['interface'] ?? '') === $interface &&
                            in_array(strtolower((string)($row['mac'] ?? '')), [$mac, $alternateMac], true)), 'ip')));
                    if (count($pairAddresses) > 1) {
                        throw new \DomainException('The two NAS MAC addresses have different DHCP reservations. Make them share one IPv4 address before saving.');
                    }
                }
                if ($bindMac === '1') {
                    $reservedIp = DeviceIdentity::effective($pair, DeviceIdentity::index($reservations, ['pair' => $pair]));
                    if ($alternateMac !== '' && $reservedIp !== null && $ip !== $reservedIp) {
                        throw new \DomainException('The two-MAC device rule does not match its DHCP reservation. Refresh the device list before saving.');
                    }
                    $ip = $reservedIp ?? $ip;
                }
                $pairReserved = $alternateMac !== '' && DeviceIdentity::effective(
                    $pair, DeviceIdentity::index($reservations, ['pair' => $pair])
                ) === $ip;
                if (!$pairReserved && !$diagnostics->hasReservation($interface, $ip, $mac) &&
                    ($alternateMac === '' || !$diagnostics->hasReservation($interface, $ip, $alternateMac))) {
                    if ($this->flag('reserveIp') || ($bindMac === '1' && $saved === null)) {
                        if ($alternateMac !== '') {
                            $candidate = $diagnostics->pairedReservationCandidate($interface, $ip, [$mac, $alternateMac]);
                            if ($candidate === null) {
                                throw new \DomainException('Could not verify one current DHCP lease for these two LAN ports. Create a reservation for one MAC in OPNsense, then refresh.');
                            }
                            $provider = $candidate['provider'];
                            $reserveMac = $candidate['mac'];
                        } else {
                            $provider = $diagnostics->reservationProvider($interface, $ip, $mac);
                        }
                    }
                    $pendingMac = $provider === '' && $bindMac === '1' && $saved !== null
                        && Policy::bindsMac($saved) && $saved['ip'] === $ip;
                    if ($provider === '' && !$pendingMac) {
                        throw new \DomainException('A DHCP reservation is required. Refresh to reserve the device’s current lease, or create a reservation in OPNsense.');
                    }
                }
            }
            $result = Operations::change(function (BlankVpn $model) use (
                $assignmentId, $saved, $ip, $ipv6, $mac, $alternateMac, $kind, $mode, $interface, $label, $profile, $backup, $failure,
                $killSwitch, $torrentMode, $provider, $reserveMac, $nativeTailnet, $bindMac, $onDemand, $pendingMac
            ) {
                $settings = Policy::settings($model);
                if (!$nativeTailnet && !in_array($interface, $settings['interfaces'], true)) {
                    throw new \DomainException('Add this device’s LAN or VLAN under Routing settings before saving the policy.');
                }
                if ($kind === 'lan' && in_array($interface, $settings['tailscaleInterfaces'], true)) {
                    throw new \DomainException('Use an interface managed by Local routing for this device.');
                }
                if ($kind === 'tailnet' && !$nativeTailnet && (!in_array($interface, $settings['tailscaleInterfaces'], true) ||
                    !Policy::tailnetInterface($interface))) {
                    throw new \DomainException('Select a configured Tailscale transit interface that preserves peer addresses.');
                }
                if ($mode === 'multi' && in_array($interface, $settings['strictInterfaces'], true)) {
                    throw new \DomainException('Turn off Block devices without a rule on this interface to use Multi-Path.');
                }
                $profile = $this->resolveProxyChoice($model, $profile);
                $backup = $failure === 'backup' ? $this->resolveProxyChoice($model, $backup, [$profile]) : '';
                if ((TorService::choiceIncludesTor($model, $profile) ||
                    TorService::choiceIncludesTor($model, $backup)) && Policy::usesBase($mode) && $failure === 'wan') {
                    throw new \DomainException('Tor routing cannot fall back to the ISP WAN. Turn on this device’s Kill Switch.');
                }
                $profiles = Policy::routes($model);
                if ($profile !== '' && (!isset($profiles[$profile]) || !self::routeConfigured($profiles[$profile]) ||
                    ($mode === 'full_multi' && !SmartRouting::canResolve($profiles[$profile])))) {
                    throw new \DomainException('The selected exit is missing or its configuration has changed.');
                }
                if ($failure === 'backup' && ($backup === $profile || !isset($profiles[$backup]) || !self::routeConfigured($profiles[$backup]))) {
                    throw new \DomainException('Choose a different, configured backup exit.');
                }
                $node = null;
                $prior = [];
                $configuredAssignments = Policy::assignments($model);
                if ($assignmentId !== '' && ($configuredAssignments[$assignmentId] ?? null) !== $saved) {
                    throw new \DomainException('This device rule changed. Refresh and open it again.');
                }
                $effectiveAssignments = Policy::routingAssignments($configuredAssignments, new Diagnostics());
                foreach ($configuredAssignments as $id => $row) {
                    if ($row['interface'] !== $interface) {
                        continue;
                    }
                    $tailnet = ($row['kind'] ?? '') === 'tailnet';
                    if ($id === $assignmentId || ($assignmentId === '' && (
                        $kind === 'tailnet' && $tailnet && $row['ip'] === $ip ||
                        $kind === 'lan' && !$tailnet && $row['mac'] === $mac))) {
                        $node = $model->assignments->assignment->getChild($id);
                        $prior = $effectiveAssignments[$id];
                    } elseif ($kind === 'lan' && !$tailnet && array_intersect(
                        array_filter([$mac, $alternateMac]), DeviceIdentity::macs($row))) {
                        throw new \DomainException('One of these MAC addresses already belongs to another device rule.');
                    } elseif ((!$pendingMac && $effectiveAssignments[$id]['ip'] === $ip) ||
                        ($ipv6 !== '' && ($row['ipv6'] ?? '') === $ipv6)) {
                        throw new \DomainException('This address already has an assignment on the selected interface.');
                    }
                }
                if ($provider !== '') {
                    (new Diagnostics())->reserveDevice($provider, $interface, $ip, $reserveMac);
                }
                if ($node === null) {
                    $node = $model->assignments->assignment->add();
                }
                $node->ip = $ip;
                $node->mac = $kind === 'lan' ? $mac : '';
                $node->alternateMac = $kind === 'lan' ? $alternateMac : '';
                $node->ipv6 = $ipv6;
                if (($prior['networkBypassIpv6'] ?? '') !== '' && $prior['networkBypassIpv6'] !== $ipv6) {
                    $node->networkBypassIpv6 = '';
                }
                $node->kind = $kind;
                $node->mode = $mode;
                $node->interface = $interface;
                $node->label = $label;
                $node->profile = $profile;
                $node->backup = $failure === 'backup' ? $backup : '';
                $node->failure = $failure;
                $node->torrentMode = $torrentMode ? '1' : '0';
                $node->bindMac = $kind === 'lan' ? $bindMac ?? ($prior['bindMac'] ?? '0') : '0';
                $node->onDemand = $onDemand ?? ($prior['onDemand'] ?? '1');
                // Older clients express the one-exit policy through failure instead of a checkbox.
                $node->killSwitch = $killSwitch ?? ($mode === 'multi' ? ($prior['killSwitch'] ?? '') : '');
                $changed = ($prior['ip'] ?? '') !== $ip || ($prior['ipv6'] ?? '') !== $ipv6 ||
                    ($prior['alternateMac'] ?? '') !== $alternateMac ||
                    Policy::mode($prior) !== $mode || ($prior['profile'] ?? '') !== $profile ||
                    ($prior['backup'] ?? '') !== ($failure === 'backup' ? $backup : '') ||
                    ($prior['failure'] ?? '') !== $failure ||
                    Policy::killSwitch($prior) !== Policy::killSwitch(Policy::fields($node)) ||
                    Policy::torrentMode($prior) !== Policy::torrentMode(Policy::fields($node)) ||
                    Policy::bindsMac($prior) !== Policy::bindsMac(Policy::fields($node));
                $policy = Policy::scope($settings, Policy::assignmentScope(['kind' => $kind]));
                $live = $policy['enabled'] && $policy['coverage'] === 'device' && !Policy::assignmentPaused($prior);
                return [
                    'settings' => $settings, 'reload' => $live, 'dhcpProvider' => $provider,
                    'killSwitchReset' => $live && $changed ?
                        array_values(array_unique(array_filter([
                            $pendingMac ? '' : $ip, $ipv6, $prior['ip'] ?? '', $prior['ipv6'] ?? ''
                        ]))) : []
                ];
            });
            $reset = $result['killSwitchReset'] !== [];
            $result = ['applied' => $result['reload'] && !$pendingMac, 'killSwitchReset' => $reset];
            if ($provider !== '') {
                $result['message'] = 'IP address reserved and device rule saved.';
            } elseif ($pendingMac) {
                $result['message'] = 'Device rule saved. Waiting for a matching DHCP reservation.';
            }
            if ($result['applied'] && !$reset && $this->flag('switchNow')) {
                try {
                    $result['reconnected'] = Operations::switchDevice($ip, Policy::settings(new BlankVpn()));
                } catch (\Throwable) {
                    $result['warning'] = 'The policy was applied. Existing internet sessions could not be checked.';
                }
            }
            return $result;
        }), true, true);
    }

    public function setNetworkDeviceAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $id = $this->input('id', 64);
            $label = $this->request->hasPost('label') ? trim($this->input('label', 400)) : null;
            $bypass = $this->request->hasPost('networkBypass') ? $this->flag('networkBypass') : null;
            if (($label !== null && !preg_match('/^[^\p{C}<>]{0,100}$/uD', $label)) ||
                ($label === null && $bypass === null)) {
                throw new \DomainException('Enter a valid device name or change its Bypass setting.');
            }
            $result = Operations::change(function (BlankVpn $model) use ($id, $label, $bypass) {
                $assignments = Policy::assignments($model);
                $saved = $assignments[$id] ?? [];
                if ($id !== '' && $saved === []) {
                    throw new \DomainException('This device rule no longer exists. Refresh and try again.');
                }
                $settings = Policy::settings($model);
                $diagnostics = new Diagnostics();
                $provider = '';
                $reservation = null;
                if ($saved === []) {
                    [$identity, $provider] = $this->newNetworkDevice($settings, $assignments, $diagnostics);
                    $reservation = $identity['ip'];
                    $node = $model->assignments->assignment->add();
                    foreach ($identity as $field => $value) {
                        $node->$field = $value;
                    }
                    $node->mode = 'default';
                } else {
                    $identity = $saved;
                    $node = $model->assignments->assignment->getChild($id);
                }
                if ($label !== null) {
                    $node->label = $label;
                }
                $wasBypassed = ($saved['networkBypass'] ?? '') === '1';
                $changed = $bypass !== null && $wasBypassed !== $bypass;
                $ipv6 = '';
                if ($changed) {
                    if ($bypass && self::networkBypassActive($settings) && $settings['networkKillSwitch']) {
                        throw new \DomainException('Turn off the Whole-Network Kill Switch before enabling Bypass.');
                    }
                    if ($bypass && !self::networkBypassInterface($settings, $identity)) {
                        throw new \DomainException('Choose a device on a managed LAN or VLAN to use Bypass.');
                    }
                    if ($bypass) {
                        $reservation ??= DeviceIdentity::reservation(
                            $identity['interface'], $identity['mac'], $diagnostics->reservations(true)
                        );
                        $ipv6 = $saved === [] ? $identity['ipv6']
                            : ($diagnostics->confirmedNeighborIpv6Addresses([$identity])[0] ?? '');
                    }
                    $node->networkBypass = $bypass ? '1' : '0';
                    $node->networkBypassIpv6 = $ipv6;
                }
                if ($provider !== '') {
                    $diagnostics->reserveDevice($provider, $identity['interface'], $identity['ip'], $identity['mac']);
                }
                $reload = $changed && self::networkBypassActive($settings);
                return [
                    'reload' => $reload,
                    'dhcpProvider' => $provider,
                    'pendingReservation' => $bypass === true && $changed && $reservation === null
                ];
            });
            return [
                'message' => $result['pendingReservation'] ? 'Device saved. Bypass waits for a matching DHCP reservation.'
                    : 'Device settings saved.'
            ];
        }), true, true);
    }

    private function newNetworkDevice(array $settings, array $assignments, Diagnostics $diagnostics): array
    {
        $identity = [
            'kind' => 'lan',
            'interface' => $this->input('interface', 20),
            'ip' => $this->input('ip', 45),
            'mac' => strtolower($this->input('mac', 17)),
            'ipv6' => Policy::ipv6Address(trim($this->input('ipv6', 45))),
            'bindMac' => $this->flag('bindMac') ? '1' : '0'
        ];
        if (!self::networkBypassInterface($settings, $identity) || !Policy::validMac($identity['mac']) ||
            !filter_var($identity['ip'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            throw new \DomainException('Choose a LAN device with a valid DHCP lease or reservation.');
        }
        $effective = Policy::routingAssignments($assignments, $diagnostics);
        foreach ($assignments as $id => $other) {
            if ($other['interface'] === $identity['interface'] && (
                $other['mac'] === $identity['mac'] || $effective[$id]['ip'] === $identity['ip'] ||
                ($identity['ipv6'] !== '' && $other['ipv6'] === $identity['ipv6'])
            )) {
                throw new \DomainException('This device or address already has a saved rule. Refresh and edit the existing rule.');
            }
        }
        if ($identity['ipv6'] !== '' && $diagnostics->confirmedNeighborIpv6Addresses([$identity]) === []) {
            throw new \DomainException('This IPv6 address could not be confirmed on the device. Refresh or leave it blank.');
        }
        $provider = '';
        if (!$diagnostics->hasReservation($identity['interface'], $identity['ip'], $identity['mac'])) {
            if ($this->flag('reserveIp')) {
                $provider = $diagnostics->reservationProvider($identity['interface'], $identity['ip'], $identity['mac']);
            }
            if ($provider === '') {
                throw new \DomainException('Reserve the device’s current DHCP address before saving.');
            }
        }
        return [$identity, $provider];
    }

    private static function networkBypassInterface(array $settings, array $row): bool
    {
        return ($row['kind'] ?? 'lan') !== 'tailnet' && Policy::interfaceId($row['interface']) &&
            in_array($row['interface'], $settings['interfaces'], true) &&
            !in_array($row['interface'], $settings['tailscaleInterfaces'], true) &&
            isset(Policy::availableInterfaces()[$row['interface']]);
    }

    private static function networkBypassActive(array $settings): bool
    {
        return $settings['enabled'] && $settings['coverage'] === 'network'
            && in_array($settings['networkMode'], ['full', 'full_multi', 'multi'], true);
    }

    private static function loadedNetworkBypassSources(string $id): array
    {
        if ($id === '') {
            return [];
        }
        $loaded = Firewall::loadedRules() ?? [];
        $sources = [];
        foreach (['inet', 'inet6'] as $family) {
            $source = $loaded[Policy::marker('device_bypass_guard', $id . ':' . $family)]['source'] ?? '';
            if (filter_var($source, FILTER_VALIDATE_IP)) {
                $sources[] = $source;
            }
        }
        return $sources;
    }

    public function setTailnetRuleEnabledAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $id = $this->input('id', 64);
            if (!$this->request->hasPost('enabled')) {
                throw new \DomainException('Choose whether to enable or disable this Tailscale rule.');
            }
            $enable = $this->flag('enabled');
            $result = Operations::change(function (BlankVpn $model) use ($id, $enable) {
                $row = Policy::assignments($model)[$id] ?? null;
                if (($row['kind'] ?? '') !== 'tailnet') {
                    throw new \DomainException('Select a saved Tailscale rule.');
                }
                if (Policy::assignmentPaused($row) === !$enable) {
                    return ['killSwitchReset' => []];
                }
                $settings = Policy::settings($model);
                $live = $settings['tailnetEnabled'] && $settings['tailnetCoverage'] === 'device';
                if ($enable && $live && $row['interface'] === Policy::TAILSCALE_DEVICE) {
                    $diagnostics = new Diagnostics();
                    $setup = $diagnostics->nativeTailnetSetup($diagnostics->tailnetStatus());
                    if (!$setup['ready']) {
                        throw new \DomainException($setup['reason']);
                    }
                }
                $model->assignments->assignment->getChild($id)->paused = $enable ? '0' : '1';
                return [
                    'reload' => $live,
                    'killSwitchReset' => $live ? array_values(array_filter([$row['ip'], $row['ipv6'] ?? ''])) : []
                ];
            });
            return ['killSwitchReset' => $result['killSwitchReset'] !== []];
        }), true, true);
    }

    public function removeAssignmentAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $id = $this->input('id', 64);
            $result = Operations::change(function (BlankVpn $model) use ($id) {
                $row = Policy::routingAssignments(Policy::assignments($model), new Diagnostics())[$id] ?? null;
                if ($row === null) {
                    throw new \DomainException('This device policy no longer exists.');
                }
                $model->assignments->assignment->del($id);
                $settings = Policy::settings($model);
                $policy = Policy::scope($settings, Policy::assignmentScope($row));
                $live = $policy['enabled'] && $policy['coverage'] === 'device' && !Policy::assignmentPaused($row);
                $networkBypass = self::networkBypassActive($settings) && ($row['networkBypass'] ?? '') === '1';
                return [
                    'ip' => $row['ip'], 'reload' => $live || $networkBypass,
                    'killSwitchReset' => $networkBypass ? self::loadedNetworkBypassSources($id)
                        : ($live ? array_values(array_filter([$row['ip'], $row['ipv6'] ?? ''])) : [])
                ];
            });
            if ($result['killSwitchReset'] !== []) {
                return ['killSwitchReset' => true];
            }
            if ($result['reload'] && $result['ip'] !== '') {
                try {
                    return ['reconnected' => Operations::switchDevice($result['ip'], Policy::settings(new BlankVpn()))];
                } catch (\Throwable) {
                    return ['warning' => 'The policy was removed. Existing internet sessions could not be checked.'];
                }
            }
            return [];
        }), true, true);
    }

    public function saveServiceAction()
    {
        return $this->respond(function () {
            $id = $this->input('id', 64);
            $name = $this->name();
            $domains = SmartRouting::destinations($this->input('domains', SmartRouting::MAX_DOMAIN_BYTES));
            $profile = $this->input('profile', 80);
            return Operations::exclusive(fn () => $this->saveDomainList($id, $profile, $name, $domains));
        }, true, true);
    }

    public function saveManagedServiceAction()
    {
        return $this->respond(function () {
            $id = $this->input('id', 64);
            if (!in_array($id, [ChinaRules::ID, YouTubeRules::ID, AppleRules::ID, GoogleRules::ID], true)) {
                throw new \DomainException('Choose a built-in Multi-Path list.');
            }
            $include = SmartRouting::managedEdits($this->input('include', 131072));
            $exclude = SmartRouting::managedEdits($this->input('exclude', 131072));
            return Operations::exclusive(fn () => Operations::change(function (BlankVpn $model) use ($id, $include, $exclude) {
                $services = SmartRouting::services($model);
                $previous = $services[$id];
                if (empty($previous['managed'])) {
                    throw new \DomainException('This built-in Multi-Path list is not available.');
                }
                $node = $model->services->service->getChild($id);
                if ($node === null) {
                    $node = $model->services->service->add($id);
                    $node->name = $previous['name'];
                    $node->domains = match ($id) {
                        YouTubeRules::ID => YouTubeRules::MARKER,
                        AppleRules::ID => AppleRules::MARKER,
                        GoogleRules::ID => GoogleRules::MARKER,
                        default => ChinaRules::MARKER,
                    };
                    $node->scope = 'both';
                }
                $node->include = implode(',', $include);
                $node->exclude = implode(',', $exclude);
                $current = SmartRouting::services($model)[$id];
                if ($current['profile'] !== '') {
                    $bypass = $current['profile'] === SmartRouting::BYPASS;
                    $sameMode = array_filter(SmartRouting::boundServices($services), static fn (array $service): bool =>
                        ($service['profile'] === SmartRouting::BYPASS) === $bypass);
                    SmartRouting::checkOverlap($sameMode, $id,
                        array_values(array_diff($current['domains'], $previous['domains'])), $current['name']);
                }
                $settings = Policy::effectiveRouting($model);
                return $this->serviceChange($model, $settings, $previous === $current ? [] : [$previous, $current]);
            }));
        }, true, true);
    }

    public function serviceEntriesAction()
    {
        return $this->respond(function () {
            $id = $this->input('id', 64);
            $service = SmartRouting::services(new BlankVpn())[$id] ?? null;
            if ($service === null) {
                throw new \DomainException('This custom Multi-Path list no longer exists.');
            }
            return ['id' => $id, 'domains' => !empty($service['managed'])
                ? SmartRouting::effectiveManagedDestinations($id, $service['include'] ?? [], $service['exclude'] ?? [])
                : $service['domains']];
        });
    }

    public function testServiceRouteAction()
    {
        return $this->respond(function () {
            $model = new BlankVpn();
            $settings = Policy::effectiveRouting($model);
            $id = $this->input('id', 64);
            $service = SmartRouting::forwardServices($settings, SmartRouting::services($model))[$id] ?? null;
            if ($service === null || !SmartRouting::hasDomains($service['domains'])) {
                throw new \DomainException('Enable Multi-Path and assign a server to this domain list first.');
            }
            $profiles = Policy::routes($model);
            $profile = $profiles[$service['profile']] ?? [];
            $table = SmartRouting::table($service);
            $name = SmartRouting::testHostname($service['domains']);
            $loaded = Firewall::loadedRules();
            if ($loaded === null) {
                throw new \RuntimeException('The router could not read the active firewall rules.');
            }
            $marker = SmartRouting::addressEntries($service['domains']) === [] ? 'service' : 'service_dns';
            $results = [];
            $answerChecks = [];
            $nat = Firewall::loadedNat();
            $devices = Policy::deviceAssignments($settings, Policy::assignments($model, true));
            $protectedDevices = [];
            foreach ($devices as $deviceId => $device) {
                if (!Policy::usesMultiPath(Policy::mode($device)) || !Policy::killSwitch($device)) {
                    continue;
                }
                $dnsRule = $loaded[Policy::marker('dns', $deviceId . ':inet')] ?? [];
                $port = $dnsRule['port'] ?? 0;
                if ($port !== 0 && $port !== Resolver::scopedPort(Resolver::LOCAL_PORT,
                    Policy::assignmentScope($device) === 'tailscale')) {
                    $protectedDevices[$device['interface']] = $port;
                }
            }
            foreach ($settings['smartInterfaces'] as $interface) {
                $tailnet = in_array($interface, $settings['scopes']['tailscale']['smartInterfaces'] ?? [], true);
                $policy = $settings['scopes'][$tailnet ? 'tailscale' : 'local'];
                if (SmartRouting::forScope([$service], $policy['scope']) === []) {
                    continue;
                }
                $wholeCombined = $policy['coverage'] === 'network' && $policy['networkMode'] === 'full_multi';
                $protectedNetwork = $policy['coverage'] === 'network' && $policy['networkKillSwitch'];
                $base = $wholeCombined ? ($profiles[$policy['networkProfile']] ?? []) : [];
                $route = $loaded[Policy::marker($marker, $id . ':' . $interface)] ?? [];
                $key = 'network:' . $interface;
                $port = match (true) {
                    $wholeCombined && $protectedNetwork => Resolver::protectedCombinedPort($base),
                    $wholeCombined && ($loaded[Policy::marker('wan_fallback', $key . ':inet')]['action'] ?? '') === 'pass' =>
                        Resolver::COMBINED_FALLBACK_PORT,
                    $wholeCombined => Resolver::combinedPort($base),
                    $protectedNetwork => Resolver::PROTECTED_MULTI_PORT,
                    default => Resolver::SERVICE_PORT
                };
                $port = $protectedDevices[$interface] ?? Resolver::scopedPort($port, $tailnet);
                $tag = Policy::marker('smart', $interface);
                $scope = $loaded[Policy::marker('combined_scope', $interface)] ??
                    $loaded[Policy::marker('smart_scope', $interface)] ?? [];
                if (($route['action'] ?? '') !== 'pass' || ($route['table'] ?? '') !== $table ||
                    ($route['tagged'] ?? '') !== $tag || ($scope['tag'] ?? '') !== $tag ||
                    ($route['gateway'] ?? '') !== ($profile['interface'] ?? '')) {
                    $guard = $loaded[Policy::marker($marker . '_guard', $id . ':' . $interface)] ?? [];
                    $results[$interface] = ($guard['action'] ?? '') === 'block' && ($guard['tagged'] ?? '') === $tag &&
                        ($guard['table'] ?? '') === $table && ($scope['tag'] ?? '') === $tag
                        ? 'Selected server unavailable. Matching traffic is blocked'
                        : 'Selected tunnel rule unavailable';
                    continue;
                }
                if (($wholeCombined || $protectedNetwork) &&
                    !Firewall::dnsRedirectLoaded($loaded, $nat, $key, $port, 'inet')) {
                    $results[$interface] = 'Client DNS redirect missing';
                    continue;
                }
                if (!isset($answerChecks[$port])) {
                    $raw = (new Backend())->configdpRun('blankvpn test_service_dns', [(string)$port, $name], false, 8);
                    $addresses = json_decode($raw, true);
                    if (!is_array($addresses)) {
                        throw new \RuntimeException('The router DNS diagnostic did not return a result.');
                    }
                    $answerChecks[$port] = [$addresses, $addresses === [] ? [] :
                        SmartRouting::matchedAddresses($table, $addresses)];
                }
                [$addresses, $matched] = $answerChecks[$port];
                $results[$interface] = match (true) {
                    $addresses === [] => 'No IPv4 DNS answer through the selected server',
                    count($matched) !== count($addresses) =>
                        count($matched) . ' of ' . count($addresses) . ' answers learned by PF',
                    default => 'DNS and firewall match ' . ($profile['name'] ?? $route['gateway'])
                };
            }
            return ['host' => $name, 'results' => $results];
        }, true, true);
    }

    public function setServiceDestinationAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $id = $this->input('id', 64);
            if ($id === '') {
                throw new \DomainException('Choose a saved Multi-Path list.');
            }
            $result = $this->saveDomainList($id, $this->input('profile', 80), destinationOnly: true);
            // The catalog test stopped its temporary process. Verify the actual
            // assigned tunnel after applying the rule, never a substitute route.
            if (!empty($result['reload'])) {
                try {
                    $result += $this->checkMystDestination($id);
                } catch (\Throwable) {
                    $result['warning'] = 'The destination was saved, but its live connection could not be verified.';
                }
            }
            return $result;
        }), true, true);
    }

    private function checkMystDestination(string $id): array
    {
        $model = new BlankVpn();
        $profile = SmartRouting::services($model)[$id]['profile'] ?? '';
        if ($profile === '' || $profile === SmartRouting::BYPASS) {
            return [];
        }
        $route = Policy::routes($model)[$profile] ?? [];
        if (($route['kind'] ?? '') === 'proxy') {
            if (!isset(ProxyCatalog::managedMysterium()[$route['node']])) {
                return [];
            }
            if (!isset(ProxyRuntime::assignedRoutes($model)[$profile])) {
                return ['warning' => 'The Mysterium destination is saved but inactive. No live test ran.'];
            }
        } elseif (($route['provider'] ?? '') !== 'mysterium') {
            return [];
        }
        $probe = $this->probeExit($model, $route);
        $live = ['assignedProfile' => $profile, 'liveTest' => $probe];
        if (($probe['reachable'] ?? null) !== true) {
            return $live + ['warning' => 'The assigned Mysterium tunnel did not pass its live test. '
                . ($probe['detail'] ?? 'Try testing the server again.')];
        }
        Operations::recordSuccessfulProbe($model, $route);
        return $live + ['message' => sprintf('Destination saved. The assigned Mysterium tunnel passed in %d ms. Open a new connection to use it.',
            $probe['milliseconds'])];
    }

    public function updateChinaRulesAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $previousStatus = ChinaRules::status();
            $status = ChinaRules::update(static function (array $destinations): void {
                self::validateChinaOverlap(new BlankVpn(), $destinations);
            });
            try {
                $result = Operations::change(function (BlankVpn $model) use ($status) {
                    $service = SmartRouting::services($model)[ChinaRules::ID] ?? null;
                    $settings = Policy::effectiveRouting($model);
                    if ($service !== null && $service['profile'] !== '') {
                        self::validateChinaOverlap($model, ChinaRules::destinations());
                    }
                    $applied = $service === null || $service['profile'] === '' || $service['domains'] === []
                        ? ['reload' => false]
                        : $this->serviceChange($model, $settings, [$service]);
                    return $applied + ['chinaRules' => $status];
                });
                ChinaRules::prune();
                return $result;
            } catch (\Throwable $error) {
                ChinaRules::restore($previousStatus);
                if (!empty($previousStatus['available'])) {
                    try {
                        Operations::change(static fn (BlankVpn $model): array => ['reload' => true]);
                    } catch (\Throwable) {
                        syslog(LOG_ERR, 'Blank VPN could not restore the previously active China routing rules.');
                        throw new \DomainException('The previous China rules were restored in storage, but OPNsense could not reload them. Check the active firewall rules.');
                    }
                }
                throw $error;
            }
        }), true, true);
    }

    public function updateYouTubeRulesAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $previous = YouTubeRules::status();
            $status = YouTubeRules::update(static function (array $destinations): void {
                self::validateManagedOverlap(new BlankVpn(), YouTubeRules::ID, $destinations);
            });
            try {
                $result = Operations::change(function (BlankVpn $model) use ($status) {
                    $service = SmartRouting::services($model)[YouTubeRules::ID] ?? null;
                    $settings = Policy::effectiveRouting($model);
                    if ($service !== null && $service['profile'] !== '') {
                        self::validateManagedOverlap($model, YouTubeRules::ID, YouTubeRules::destinations());
                    }
                    $applied = $service === null || $service['profile'] === '' || $service['domains'] === []
                        ? ['reload' => false] : $this->serviceChange($model, $settings, [$service]);
                    return $applied + ['youtubeRules' => $status];
                });
                return $result;
            } catch (\Throwable $error) {
                YouTubeRules::restore($previous);
                if (!empty($previous['available'])) {
                    Operations::change(static fn (BlankVpn $model): array => ['reload' => true]);
                }
                throw $error;
            }
        }), true, true);
    }

    public function updateNetflixRulesAction()
    {
        return $this->respond(static function () {
            throw new \DomainException('Netflix is now a custom list. Use Edit to change its entries.');
        }, true, true);
    }

    public function updateAppleRulesAction()
    {
        return $this->updateRepositoryRules('apple');
    }

    public function updateGoogleRulesAction()
    {
        return $this->updateRepositoryRules('google');
    }

    private function updateRepositoryRules(string $kind): array
    {
        return $this->respond(fn () => Operations::exclusive(function () use ($kind): array {
            $id = $kind === 'apple' ? AppleRules::ID : GoogleRules::ID;
            $previous = RepositoryRules::saved($kind);
            $status = $kind === 'apple'
                ? AppleRules::update(static fn (array $entries) => self::validateManagedOverlap(new BlankVpn(), AppleRules::ID, $entries))
                : GoogleRules::update(static fn (array $entries) => self::validateManagedOverlap(new BlankVpn(), GoogleRules::ID, $entries));
            try {
                return Operations::change(function (BlankVpn $model) use ($id, $kind, $status): array {
                    $service = SmartRouting::services($model)[$id] ?? null;
                    $settings = Policy::effectiveRouting($model);
                    if ($service !== null && $service['profile'] !== '') {
                        self::validateManagedOverlap($model, $id,
                            $kind === 'apple' ? AppleRules::destinations() : GoogleRules::destinations());
                    }
                    $applied = $service === null || $service['profile'] === '' || $service['domains'] === []
                        ? ['reload' => false] : $this->serviceChange($model, $settings, [$service]);
                    return $applied + [$kind . 'Rules' => $status];
                });
            } catch (\Throwable $error) {
                RepositoryRules::restore($kind, $previous);
                Operations::change(static fn (BlankVpn $model): array => ['reload' => true]);
                throw $error;
            }
        }), true, true);
    }

    public function setChinaMatcherAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $enabled = $this->input('enabled', 1);
            if (!in_array($enabled, ['0', '1'], true)) {
                throw new \DomainException('Choose whether advanced China hostname matching is enabled.');
            }
            $previous = ChinaRules::matcherMode();
            $next = $enabled === '1' ? 'route' : 'shadow';
            ChinaRules::setMatcherMode($next);
            try {
                return Operations::change(static fn (BlankVpn $model): array => [
                    'reload' => true, 'chinaRules' => ChinaRules::status(),
                    'message' => $next === 'route'
                        ? 'Advanced China hostname matching is enabled.'
                        : 'Advanced China hostname matching is in shadow mode.',
                ]);
            } catch (\Throwable $error) {
                ChinaRules::setMatcherMode($previous);
                try {
                    Operations::change(static fn (BlankVpn $model): array => ['reload' => true]);
                } catch (\Throwable) {
                    syslog(LOG_ERR, 'Blank VPN could not restore the previous China DNS matcher mode.');
                    throw new \DomainException('The DNS matcher setting was restored, but routing could not be reloaded. Check the active firewall rules.');
                }
                throw $error;
            }
        }), true, true);
    }

    public function saveGroupAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $name = trim($this->input('name', 80));
            $id = trim($this->input('id', 64));
            $members = json_decode($this->input('members', 16384), true);
            if (!is_array($members) || !array_is_list($members)) {
                throw new \DomainException('Select the servers for this group in failover order.');
            }
            return Operations::change(function (BlankVpn $model) use ($id, $name, $members) {
                $resolved = [];
                // A new proxy route may need to reuse a full slot. Protect every
                // selected saved route, including choices represented by a catalog
                // node, before resolving the first new member.
                $selected = array_values(array_filter($members, 'is_string'));
                $selectedNodes = [];
                foreach ($selected as $member) {
                    if (preg_match('/^proxy-([a-f0-9]{64})$/D', $member, $match)) {
                        $selectedNodes[$match[1]] = true;
                    }
                }
                foreach (ProxyRuntime::routes($model) as $route) {
                    if (isset($selectedNodes[$route['node']])) {
                        $selected[] = $route['id'];
                    }
                }
                foreach ($members as $member) {
                    if (is_string($member)) {
                        $resolved[] = $this->resolveProxyChoice($model, $member, [...$selected, ...$resolved]);
                    }
                }
                $resolved = array_values(array_unique($resolved));
                $routes = Policy::routes($model, false);
                $previous = $id === '' ? null : (RouteGroups::all($model)[$id]['members'] ?? null);
                $groupId = RouteGroups::save($model, $id === '' ? null : $id, $name, $resolved, $routes);
                if ($previous !== $resolved) {
                    RouteGroups::resetActive($groupId);
                }
                $settings = Policy::effectiveRouting($model);
                $interfaces = [];
                foreach (Policy::scopes($settings) as $scope) {
                    if ($scope['coverage'] === 'network' && Policy::usesBase($scope['networkMode'])) {
                        $interfaces = [...$interfaces, ...$scope['interfaces']];
                    }
                }
                return [
                    'reload' => Policy::anyEnabled(Policy::settings($model)),
                    'killSwitchReset' => Policy::segmentNetworks(array_values(array_unique($interfaces))),
                    'id' => $groupId,
                    'members' => $resolved
                ];
            });
        }), true, true);
    }

    public function removeGroupAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $id = $this->input('id', 64);
            if (!RouteGroups::isId($id)) {
                throw new \DomainException('Choose a saved server group.');
            }
            return Operations::change(function (BlankVpn $model) use ($id) {
                $group = RouteGroups::all($model)[$id] ?? null;
                if ($group === null) {
                    throw new \DomainException('This server group no longer exists.');
                }
                $settings = Policy::settings($model);
                $refs = [$settings['networkProfile'], $settings['networkBackupProfile'],
                    $settings['defaultProfile'], $settings['defaultBackupProfile'],
                    $settings['tailnetNetworkProfile'], $settings['tailnetNetworkBackupProfile']];
                foreach (Policy::assignments($model) as $row) {
                    array_push($refs, $row['profile'], $row['backup']);
                }
                array_push($refs, ...array_column(SmartRouting::services($model), 'profile'));
                if (in_array($id, $refs, true)) {
                    throw new \DomainException('Choose another destination everywhere this group is used before removing it.');
                }
                $model->groups->group->del(substr($id, strlen('group-')));
                RouteGroups::resetActive($id);
                return ['reload' => false];
            });
        }), true, true);
    }

    private function saveDomainList(string $id, string $profileId, ?string $name = null, ?array $domains = null,
        bool $destinationOnly = false
    ): array
    {
        return Operations::change(function (BlankVpn $model) use ($id, $name, $domains, $profileId, $destinationOnly) {
            $services = SmartRouting::services($model);
            $previous = $services[$id] ?? null;
            if ($id !== '' && $previous === null) {
                throw new \DomainException('This Multi-Path list no longer exists.');
            }
            if ($id === '' && count(array_filter($services, static fn (array $service): bool => empty($service['managed']))) >=
                SmartRouting::MAX_CUSTOM_SERVICES) {
                throw new \DomainException('Remove an existing service before adding another.');
            }
            if (!empty($previous['managed']) && $name !== null) {
                throw new \DomainException('Built-in Multi-Path lists are updated from the repository and cannot be edited.');
            }
            $domains ??= !empty($previous['managed'])
                ? SmartRouting::effectiveManagedDestinations($id, $previous['include'] ?? [], $previous['exclude'] ?? [])
                : $previous['domains'];
            if ($name !== null) {
                $candidate = $services;
                $candidate[$id ?: '__new__'] = ['domains' => $domains];
                SmartRouting::checkTotalDestinations($candidate);
            }
            if (!empty($previous['managed']) && $profileId !== '' && $domains === []) {
                throw new \DomainException('Get the built-in rules before assigning this list.');
            }
            $scope = 'both';
            if ($profileId !== '') {
                $bypass = $profileId === SmartRouting::BYPASS;
                $sameMode = array_filter(SmartRouting::boundServices($services), static fn (array $service): bool =>
                    ($service['profile'] === SmartRouting::BYPASS) === $bypass);
                $previousProfile = $previous['profile'] ?? '';
                if (SmartRouting::needsOverlapCheck($previous, $profileId, $domains, $destinationOnly)) {
                    SmartRouting::checkOverlap($sameMode, $id,
                        $previous !== null && $profileId === $previousProfile
                            ? array_values(array_diff($domains, $previous['domains'])) : $domains,
                        $name ?? (string)($previous['name'] ?? 'This list'));
                }
                if (!$bypass) {
                    $profileId = $this->resolveProxyChoice($model, $profileId);
                    $routes = Policy::routes($model);
                    $profile = $routes[$profileId] ?? [];
                    $group = RouteGroups::all($model)[$profileId] ?? null;
                    $configured = $group === null ? $profile !== [] && self::savedRouteConfigured($profile)
                        : RouteGroups::hasConfiguredMember($group['members'], $routes,
                            self::savedRouteConfigured(...));
                    if (!$configured) {
                        throw new \DomainException('Select a configured VPN or proxy server.');
                    }
                    if (SmartRouting::hasDomains($domains) && !SmartRouting::canResolve($profile)) {
                        throw new \DomainException('Select an exit with IPv4 DNS support to route domain names.');
                    }
                }
            }
            $node = $id === '' ? $model->services->service->add() : $model->services->service->getChild($id);
            if ($node === null && !empty($previous['managed']) && $id === ChinaRules::ID) {
                $node = $model->services->service->add($id);
                $node->name = 'China Rules';
                $node->domains = ChinaRules::MARKER;
            }
            if ($node === null && !empty($previous['managed']) && $id === YouTubeRules::ID) {
                $node = $model->services->service->add($id);
                $node->name = YouTubeRules::NAME;
                $node->domains = YouTubeRules::MARKER;
            }
            if ($node === null && !empty($previous['managed']) && $id === AppleRules::ID) {
                $node = $model->services->service->add($id);
                $node->name = AppleRules::NAME;
                $node->domains = AppleRules::MARKER;
            }
            if ($node === null && !empty($previous['managed']) && $id === GoogleRules::ID) {
                $node = $model->services->service->add($id);
                $node->name = GoogleRules::NAME;
                $node->domains = GoogleRules::MARKER;
            }
            if ($name !== null) {
                $node->name = $name;
                $node->domains = SmartRouting::storeDestinations($domains);
            }
            $node->profile = $profileId;
            $node->scope = $scope;
            $settings = Policy::effectiveRouting($model);
            $current = ['profile' => $profileId, 'domains' => $domains, 'scope' => $scope];
            $changed = $current != array_intersect_key($previous ?? [], $current);
            $result = $this->serviceChange($model, $settings, $changed ? array_filter([$previous, $current]) : []);
            if ($name !== null) {
                $stored = str_starts_with((string)$node->domains, '@custom-list:');
                $result['service'] = [
                    'id' => (string)$node->getAttribute('uuid'), 'name' => $name,
                    'profile' => $profileId, 'domains' => $stored ? [] : $domains,
                    'entryCount' => count($domains), 'stored' => $stored, 'scope' => $scope
                ];
            }
            return $result;
        });
    }

    private function serviceChange(BlankVpn $model, array $settings, array $changed): array
    {
        if (Operations::sameServicePath($changed, Policy::routes($model))) {
            return ['reload' => false, 'killSwitchReset' => []];
        }
        $reset = [];
        $reload = false;
        $assignments = Policy::routingAssignments(Policy::assignments($model, true), new Diagnostics());
        foreach (Policy::scopes($settings) as $scope) {
            $active = SmartRouting::activeServices($scope, $changed);
            if ($active === []) {
                continue;
            }
            $reload = true;
            $rows = Policy::deviceAssignments($scope, $assignments);
            // A saved destination or exit change must shed existing PF states so
            // the next connection is classified against the new DNS/PF path.
            // Multi-Path dnsmasq listeners run with cache-size=0; client-side
            // DNS caches cannot be cleared from the router.
            array_push($reset, ...Operations::serviceStateScopes($scope, $rows));
            if (in_array(SmartRouting::BYPASS, array_column($active, 'profile'), true)) {
                array_push($reset, ...Operations::bypassStateScopes($scope, $rows));
            }
        }
        return ['reload' => $reload, 'killSwitchReset' => array_values(array_unique($reset))];
    }

    private static function validateChinaOverlap(BlankVpn $model, array $destinations): void
    {
        self::validateManagedOverlap($model, ChinaRules::ID, $destinations);
    }

    private static function validateManagedOverlap(BlankVpn $model, string $id, array $destinations): void
    {
        $services = SmartRouting::services($model);
        $managed = $services[$id] ?? null;
        if ($managed === null || $managed['profile'] === '') {
            return;
        }
        $destinations = array_values(array_diff(SmartRouting::applyManagedEdits(
            $destinations, $managed['include'] ?? [], $managed['exclude'] ?? []), $managed['domains']));
        unset($services[$id]);
        $bypass = $managed['profile'] === SmartRouting::BYPASS;
        $others = array_filter($services, static fn (array $service): bool =>
            ($service['profile'] ?? '') !== '' &&
            (($service['profile'] === SmartRouting::BYPASS) === $bypass));
        foreach (['local', 'tailscale'] as $scope) {
            SmartRouting::checkOverlap(SmartRouting::forScope($others, $scope), $id, $destinations,
                (string)($managed['name'] ?? 'This list'));
        }
    }

    public function removeServiceAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $id = $this->input('id', 64);
            return Operations::change(function (BlankVpn $model) use ($id) {
                $service = SmartRouting::services($model)[$id] ?? null;
                if (!empty($service['managed'])) {
                    throw new \DomainException('Built-in Multi-Path lists cannot be removed.');
                }
                if ($service === null || !$model->services->service->del($id)) {
                    throw new \DomainException('This Multi-Path list no longer exists.');
                }
                $settings = Policy::effectiveRouting($model);
                return $this->serviceChange($model, $settings, [$service]);
            });
        }), true, true);
    }

    private function requireUnusedByRouting(BlankVpn $model, string $profileId): void
    {
        $settings = Policy::settings($model);
        if (in_array($profileId, [$settings['networkProfile'] ?? '', $settings['networkBackupProfile'] ?? '',
            $settings['defaultProfile'] ?? '', $settings['defaultBackupProfile'] ?? '',
            $settings['tailnetNetworkProfile'] ?? '', $settings['tailnetNetworkBackupProfile'] ?? ''], true)) {
            throw new \DomainException('Choose a different exit for Whole-Network coverage first.');
        }
        foreach (SmartRouting::services($model) as $service) {
            if ($service['profile'] === $profileId) {
                throw new \DomainException('Move Multi-Path lists off this exit first.');
            }
        }
        foreach (RouteGroups::all($model) as $group) {
            if (in_array($profileId, $group['members'], true)) {
                throw new \DomainException('Remove this server from its saved groups before deleting or disabling it.');
            }
        }
    }

    public function proxyCatalogAction()
    {
        return $this->respond(fn () => ProxyCatalog::publicView(), false, true);
    }

    public function urnetworkStatusAction()
    {
        return $this->respond(fn () => (new Urnetwork($this->requireProviderUser()))->status(), false, true, true);
    }

    public function urnetworkLoginAction()
    {
        return $this->respond(fn () => Operations::exclusive(fn () =>
            (new Urnetwork($this->requireProviderUser()))->login($this->input('key', 1024))
        ), true, true, true);
    }

    public function urnetworkLogoutAction()
    {
        return $this->respond(fn () => Operations::exclusive(fn () =>
            (new Urnetwork($this->requireProviderUser()))->logout()
        ), true, true, true);
    }

    public function urnetworkLocationsAction()
    {
        return $this->respond(fn () => (new Urnetwork($this->requireProviderUser()))->locations(
            $this->input('query', 64)), true, true, true);
    }

    public function urnetworkProxiesAction()
    {
        return $this->respond(fn () => (new Urnetwork($this->requireProviderUser()))->proxies(), true, true, true);
    }

    public function urnetworkImportAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $dnsMode = ProxyCatalog::selectedDnsMode($this->input('dnsMode', 16) ?: 'auto');
            $dnsCustom = $dnsMode === 'custom' ? ProxyCatalog::dnsCustom($this->input('dnsCustom', 256)) : '';
            $endpoint = (new Urnetwork($this->requireProviderUser()))->import(
                $this->input('id', 64), $this->input('protocol', 16) ?: 'https');
            $node = ProxyImport::manual($endpoint['name'], $endpoint['protocol'] ?? 'https', $endpoint['host'],
                (string)$endpoint['port'], $endpoint['username'] ?? '', '', '', '');
            $node['customName'] = true;
            $node['provider'] = 'urnetwork';
            $node['dnsMode'] = $dnsMode;
            if ($node['dnsMode'] === 'custom') {
                $node['dnsCustom'] = $dnsCustom;
            }
            ProxyCatalog::saveManual([$node['id'] => $node]);
            return ['id' => $node['id']];
        }), true, true, true);
    }

    public function urnetworkCreateAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $dnsMode = ProxyCatalog::selectedDnsMode($this->input('dnsMode', 16) ?: 'auto');
            $dnsCustom = $dnsMode === 'custom' ? ProxyCatalog::dnsCustom($this->input('dnsCustom', 256)) : '';
            $endpoint = (new Urnetwork($this->requireProviderUser()))->create(
                $this->input('location', 64), $this->input('name', 64), $this->input('mode', 16),
                $this->input('protocol', 16) ?: 'https');
            $node = ProxyImport::manual($endpoint['name'], $endpoint['protocol'] ?? 'https', $endpoint['host'],
                (string)$endpoint['port'], $endpoint['username'] ?? '', '', '', '');
            $node['customName'] = true;
            $node['provider'] = 'urnetwork';
            $node['dnsMode'] = $dnsMode;
            if ($node['dnsMode'] === 'custom') {
                $node['dnsCustom'] = $dnsCustom;
            }
            ProxyCatalog::saveManual([$node['id'] => $node]);
            return ['id' => $node['id']];
        }), true, true, true);
    }

    public function urnetworkTunnelAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            WireGuard::preflight();
            $urnetwork = new Urnetwork($this->requireProviderUser());
            $existing = $this->input('existing', 64);
            $issued = $existing !== '' ? $urnetwork->tunnelFromExisting($existing) :
                $urnetwork->createTunnel($this->input('location', 64), $this->name(), $this->input('mode', 16));
            $name = $issued['name'];
            $mullvad = new Mullvad();
            $config = $mullvad->parseConfig($issued['config']);
            $identity = $config;
            $identity['publicKey'] = $mullvad->derivePublicKey($config['privateKey']);
            $dnsPort = Resolver::freePort(Policy::routes(new BlankVpn()));
            return $this->addProfile($name, '', $identity, $config, $dnsPort, 'urnetwork');
        }), true, true, true);
    }

    public function importProxiesAction()
    {
        return $this->respond(fn () => Operations::exclusive(
            fn () => ProxyCatalog::import($this->input('body', ProxyImport::MAX_BYTES), $this->input('name', 256))
        ), true, true, true);
    }

    public function addProxyNodeAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $node = ProxyImport::manual(
                $this->name(), $this->input('protocol', 24), trim($this->input('host', 255)),
                $this->input('port', 5), trim($this->input('username', 255)), $this->input('secret', 2048),
                trim($this->input('cipher', 80)), trim($this->input('parameters', 4096))
            );
            $node['customName'] = true;
            ProxyCatalog::saveManual([$node['id'] => $node]);
            return ['id' => $node['id']];
        }), true, true, true);
    }

    public function addSubscriptionAction()
    {
        return $this->respond(fn () => Operations::exclusive(fn () => ProxyCatalog::addFeed(
            $this->input('name', 96),
            $this->input('url', ProxyCatalog::MAX_URL_BYTES),
            $this->flag('auto'),
            array_column(ProxyRuntime::routes(new BlankVpn()), 'node')
        )), true, true, true);
    }

    public function setSubscriptionAutoAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            ProxyCatalog::setAutoRefresh($this->input('id', 64), $this->flag('auto'));
            return [];
        }), true, true);
    }

    public function setSubscriptionTunnelAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            ProxyCatalog::setSubscriptionTunnel($this->flag('enabled'), $this->input('id', 80));
            ProxyRuntime::reconcile(new BlankVpn());
            return [];
        }), true, true);
    }

    public function refreshSubscriptionAction()
    {
        return $this->respond(fn () => Operations::exclusive(fn () => ProxyCatalog::refreshFeed(
            $this->input('id', 64),
            array_column(ProxyRuntime::routes(new BlankVpn()), 'node')
        )), true, true);
    }

    public function removeSubscriptionAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            ProxyCatalog::removeFeed($this->input('id', 64), array_column(ProxyRuntime::routes(new BlankVpn()), 'node'));
            return [];
        }), true, true);
    }

    public function removeProxyNodeAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $id = $this->input('id', 64);
            $routes = array_column(ProxyRuntime::routes(new BlankVpn()), null, 'node');
            if (isset($routes[$id])) {
                Operations::change(function (BlankVpn $model) use ($id) {
                    $route = array_column(ProxyRuntime::routes($model), null, 'node')[$id] ?? null;
                    if ($route !== null) {
                        $this->requireUnusedByRouting($model, $route['id']);
                        foreach (Policy::assignments($model) as $row) {
                            if (in_array($route['id'], [$row['profile'], $row['backup']], true)) {
                                throw new \DomainException('Remove this server from device rules before deleting it.');
                            }
                        }
                        $model->proxyRoutes->route->del($route['id']);
                    }
                    return ['reload' => Policy::anyEnabled(Policy::settings($model))];
                });
            }
            ProxyCatalog::removeNode($id, array_column(ProxyRuntime::routes(new BlankVpn()), 'node'));
            return [];
        }), true, true);
    }

    public function removeProxyNodesAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $ids = $this->removalSelection(false);
            $plan = ProxyCatalog::prepareRemoval($ids, array_column(ProxyRuntime::routes(new BlankVpn()), 'node'));
            ProxyCatalog::applyRemoval($plan);
            return ['removed' => count($ids)];
        }), true, true);
    }

    public function enableProxyExitAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            ProxyCatalog::setEnabled($this->input('id', 64), true);
            return [];
        }), true, true);
    }

    public function disableProxyNodeAction()
    {
        return $this->respond(fn () => Operations::exclusive(function () {
            $id = $this->input('id', 64);
            if (in_array($id, array_column(ProxyRuntime::routes(new BlankVpn()), 'node'), true)) {
                Operations::change(function (BlankVpn $model) use ($id) {
                    $routes = array_column(ProxyRuntime::routes($model), null, 'node');
                    $route = $routes[$id] ?? null;
                    if ($route !== null) {
                        $this->requireUnusedByRouting($model, $route['id']);
                        foreach (Policy::assignments($model) as $row) {
                            if (in_array($route['id'], [$row['profile'], $row['backup']], true)) {
                                throw new \DomainException('Remove this server from device rules before disabling it.');
                            }
                        }
                        $model->proxyRoutes->route->del($route['id']);
                    }
                    return ['reload' => Policy::anyEnabled(Policy::settings($model))];
                });
            }
            ProxyCatalog::setEnabled($id, false);
            return [];
        }), true, true);
    }

    private function resolveProxyChoice(BlankVpn $model, string $choice, array $keep = []): string
    {
        if (!preg_match('/^proxy-([a-f0-9]{64})$/D', $choice, $match)) {
            return $choice;
        }
        $id = $match[1];
        $node = ProxyCatalog::read()['nodes'][$id] ?? null;
        if ($node === null || !empty($node['disabled'])) {
            throw new \DomainException('Choose an enabled proxy server.');
        }
        $routes = ProxyRuntime::routes($model);
        foreach ($routes as $route) {
            if ($route['node'] === $id) {
                return $route['id'];
            }
        }
        ProxyRuntime::preflight($node['core']);
        ProxyRuntime::prepareTunnelDriver();
        $tor = $id === ProxyCatalog::torId() && ($node['provider'] ?? '') === 'tor';
        if ($tor) {
            foreach ($model->proxyRoutes->route->iterateItems() as $saved) {
                if ((int)(Policy::fields($saved)['slot'] ?? -1) === ProxyRuntime::TOR_SLOT) {
                    throw new \DomainException('The dedicated Tor route slot is already in use.');
                }
            }
        }
        $free = $tor ? [ProxyRuntime::TOR_SLOT]
            : array_diff(ProxyRuntime::savedSlots(), array_column($routes, 'slot'));
        if (!$tor && $free === []) {
            $settings = Policy::settings($model);
            $used = [...$keep, $settings['networkProfile'], $settings['defaultProfile'],
                $settings['defaultBackupProfile'], $settings['tailnetNetworkProfile']];
            foreach (Policy::assignments($model) as $row) {
                array_push($used, $row['profile'], $row['backup']);
            }
            foreach (RouteGroups::all($model) as $group) {
                array_push($used, ...$group['members']);
            }
            array_push($used, ...array_column(SmartRouting::services($model), 'profile'));
            foreach ($routes as $route) {
                if (!in_array($route['id'], $used, true)) {
                    $model->proxyRoutes->route->del($route['id']);
                    $free = [$route['slot']];
                    break;
                }
            }
        }
        if ($free === []) {
            throw new \DomainException('All 16 proxy route slots are assigned. Remove an unused server assignment to add another.');
        }
        $route = $model->proxyRoutes->route->add();
        $route->name = $node['name'];
        $route->node = $id;
        $route->core = $node['core'];
        $route->protocol = $node['protocol'];
        $route->slot = (string)reset($free);
        return (string)$route->getAttribute('uuid');
    }

    private static function routeConfigured(array $profile): bool
    {
        return match ($profile['kind'] ?? '') {
            'proxy' => isset(ProxyCatalog::read()['nodes'][$profile['node']]),
            'native' => $profile['configured'],
            default => WireGuard::check($profile)['ok']
        };
    }

    private static function savedRouteConfigured(array $profile): bool
    {
        if (($profile['kind'] ?? '') === 'proxy') {
            $node = ProxyCatalog::read()['nodes'][$profile['node'] ?? ''] ?? null;
            return empty($profile['disabled']) && is_array($node) && empty($node['disabled']);
        }
        return match ($profile['kind'] ?? '') {
            'native' => !empty($profile['configured']) && empty($profile['disabled']),
            default => WireGuard::configured($profile)
        };
    }

    public function connectionsAction($ip = '')
    {
        return $this->respond(function () use ($ip) {
            return (new Diagnostics())->connections(rawurldecode((string)$ip));
        });
    }

    private function name(string $default = ''): string
    {
        $name = trim($this->input('name', 120)) ?: $default;
        if (!preg_match('/^[^\p{C}<>]{1,64}$/uD', $name)) {
            throw new \DomainException('Enter a profile name between 1 and 64 characters.');
        }
        return $name;
    }

    private function input(string $field, int $max, string $default = ''): string
    {
        $value = $this->request->getPost($field, null, $default);
        if (!is_string($value) || strlen($value) > $max) {
            throw new \DomainException('A submitted Blank VPN & Proxy field is invalid.');
        }
        return $value;
    }

    private function listInput(string $field): array
    {
        $items = $this->request->getPost($field, null, []);
        if (is_string($items)) {
            $items = array_filter(preg_split('/[\s,]+/', trim($items)), 'strlen');
        }
        if (!is_array($items) || count($items) > 32) {
            throw new \DomainException('A submitted Blank VPN & Proxy list exceeds the supported size.');
        }
        foreach ($items as $item) {
            if (!is_string($item) || strlen($item) > 50) {
                throw new \DomainException('A submitted Blank VPN & Proxy list contains an invalid item.');
            }
        }
        return array_values(array_unique($items));
    }

    private function removalSelection(bool $vpn): array
    {
        // One JSON field keeps large selections intact under PHP max_input_vars.
        // The bound covers all twelve subscriptions at their maximum size.
        $json = $this->input('selection', 3145728);
        $selection = json_decode($json, true, 4);
        if (!is_array($selection) || ($vpn &&
            (array_diff(array_keys($selection), ['profiles', 'nodes']) !== [] ||
             !isset($selection['profiles'], $selection['nodes'])))) {
            throw new \DomainException('The removal selection is invalid. Refresh the list and try again.');
        }
        $groups = $vpn ? $selection : ['nodes' => $selection];
        $total = 0;
        foreach ($groups as $kind => &$ids) {
            if (!is_array($ids) || !array_is_list($ids)) {
                throw new \DomainException('The removal selection must be a list of saved servers.');
            }
            $pattern = $kind === 'profiles'
                ? '/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/D'
                : '/^[a-f0-9]{64}$/D';
            foreach ($ids as $id) {
                if (!is_string($id) || preg_match($pattern, $id) !== 1) {
                    throw new \DomainException('The removal selection contains an invalid server identifier.');
                }
            }
            $ids = array_values(array_unique($ids));
            $total += count($ids);
        }
        unset($ids);
        if ($total < 1 || $total > 32768) {
            throw new \DomainException('Select between 1 and 32768 saved servers to remove.');
        }
        return $vpn ? $groups : $groups['nodes'];
    }

    private function flag(string $field): bool
    {
        return in_array($this->request->getPost($field), [true, 1, '1', 'true'], true);
    }

    private static function nativeWritesAvailable(): bool
    {
        return !isset(Config::getInstance()->object()->system->webgui->noroot) &&
            !is_file('/var/run/www_non_root');
    }

    private function respond(
        callable $work,
        bool $post = false,
        bool $allowRuntimeMessage = false,
        bool $requireHttps = false
    ): array {
        $this->response->setHeader('Cache-Control', 'no-store');
        if ($post && !$this->request->isPost()) {
            return ['ok' => false, 'error' => 'Send this operation as POST.'];
        }
        try {
            if ($requireHttps && $this->request->getScheme() !== 'https') {
                throw new \DomainException('Open the OPNsense WebGUI over HTTPS before sending VPN credentials, proxy nodes, or subscription URLs.');
            }
            if ($post && !self::nativeWritesAvailable()) {
                throw new \DomainException('This build requires standard OPNsense WebGUI mode for management actions.');
            }
            return ['ok' => true] + $work();
        } catch (ListOverlap $error) {
            return ['ok' => false, 'error' => $error->getMessage(), 'overlap' => $error->details];
        } catch (\DomainException | \InvalidArgumentException $error) {
            return ['ok' => false, 'error' => $error->getMessage()];
        } catch (\RuntimeException $error) {
            if ($allowRuntimeMessage && get_class($error) === \RuntimeException::class) {
                return ['ok' => false, 'error' => $error->getMessage()];
            }
            syslog(LOG_WARNING, 'Blank VPN operation did not complete.');
        } catch (\Throwable $error) {
            $reference = gmdate('His') . '-' . getmypid();
            syslog(LOG_ERR, 'Blank VPN ' . $reference . ' ' . get_class($error) . ' at ' .
                basename($error->getFile()) . ':' . $error->getLine());
            return ['ok' => false, 'error' => 'Blank VPN & Proxy encountered an unexpected error. Log reference ' . $reference . '.'];
        }
        return ['ok' => false, 'error' => 'Blank VPN & Proxy could not complete this operation.'];
    }
}
