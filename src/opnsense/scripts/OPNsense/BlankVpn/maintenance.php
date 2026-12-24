<?php

require_once('/usr/local/etc/inc/config.inc');

use OPNsense\BlankVpn\BlankVpn;
use OPNsense\BlankVpn\AppleRules;
use OPNsense\BlankVpn\ChinaRules;
use OPNsense\BlankVpn\DeviceBindings;
use OPNsense\BlankVpn\Diagnostics;
use OPNsense\BlankVpn\Firewall;
use OPNsense\BlankVpn\GoogleRules;
use OPNsense\BlankVpn\Mullvad;
use OPNsense\BlankVpn\NetflixRules;
use OPNsense\BlankVpn\MullvadRecovery;
use OPNsense\BlankVpn\NativeVpn;
use OPNsense\BlankVpn\OnDemand;
use OPNsense\BlankVpn\Operations;
use OPNsense\BlankVpn\Policy;
use OPNsense\BlankVpn\ProxyCatalog;
use OPNsense\BlankVpn\ProxyCores;
use OPNsense\BlankVpn\ProxyRuntime;
use OPNsense\BlankVpn\RouteGroups;
use OPNsense\BlankVpn\Resolver;
use OPNsense\BlankVpn\SmartRouting;
use OPNsense\BlankVpn\TorService;
use OPNsense\BlankVpn\WireGuard;
use OPNsense\BlankVpn\YouTubeRules;

try {
    switch ($argv[1] ?? '') {
        case 'loaded':
            $rules = Firewall::parseLoadedRules(Resolver::command(['/sbin/pfctl', '-sr']));
            echo json_encode((object)$rules, JSON_THROW_ON_ERROR), "\n";
            break;
        case 'loaded_nat':
            echo Resolver::command(['/sbin/pfctl', '-sn']);
            break;
        case 'test_service_dns':
            $port = (int)($argv[2] ?? '');
            echo json_encode(Resolver::testAddresses($port, $argv[3] ?? ''), JSON_THROW_ON_ERROR), "\n";
            break;
        case 'matched_service_addresses':
            echo json_encode(SmartRouting::testLearnedAddresses($argv[2] ?? '', $argv[3] ?? ''),
                JSON_THROW_ON_ERROR), "\n";
            break;
        case 'proxy_test':
            $nodeId = $argv[2] ?? '';
            if (!is_string($nodeId) || preg_match('/^[a-f0-9]{64}$/D', $nodeId) !== 1) {
                exit(64);
            }
            echo json_encode(Operations::readOnly(static fn (): array => ProxyRuntime::testNode($nodeId)),
                JSON_THROW_ON_ERROR), "\n";
            break;
        case 'proxy_refresh':
            $feedId = $argv[2] ?? '';
            if (!is_string($feedId) || preg_match('/^[a-f0-9]{64}$/D', $feedId) !== 1) {
                exit(64);
            }
            echo json_encode(Operations::exclusive(static function () use ($feedId): array {
                $pinned = array_column(ProxyRuntime::routes(new BlankVpn()), 'node');
                return ProxyCatalog::refreshFeed($feedId, $pinned);
            }), JSON_THROW_ON_ERROR), "\n";
            break;
        case 'proxies':
            $model = new BlankVpn();
            $activeProxies = array_fill_keys(ProxyRuntime::reconcile($model)['active'], true);
            $onDemand = OnDemand::exits($model);
            OnDemand::reconcileWireGuard($model, $onDemand);
            if ($onDemand !== []) {
                $proxies = ProxyRuntime::routes($model);
                $old = Firewall::health();
                $health = $old;
                foreach (array_keys($onDemand) as $id) {
                    if (!isset($proxies[$id]) || isset($activeProxies[$id])) {
                        $health[$id] = ['onDemand' => true];
                    }
                }
                if ($health !== $old) {
                    Policy::writeState('health.json', json_encode($health, JSON_THROW_ON_ERROR));
                }
            }
            echo "ok\n";
            break;
        case 'resolver':
            Resolver::reconcile(new BlankVpn());
            echo "ok\n";
            break;
        case 'smart_status':
            $model = new BlankVpn();
            echo json_encode((object)SmartRouting::countLearned(Policy::effectiveRouting($model),
                SmartRouting::services($model)), JSON_THROW_ON_ERROR), "\n";
            break;
        case 'reset_ip':
            $ip = $argv[2] ?? '';
            $network = str_contains($ip, '/') ? Policy::cidr($ip) : null;
            if (!filter_var($ip, FILTER_VALIDATE_IP) && $network === null) {
                exit(64);
            }
            Operations::resetManagedSource($network ?? $ip);
            echo "ok\n";
            break;
        case 'reset_tailnet':
            $source = $argv[2] ?? '';
            if (!in_array($source, [Policy::TAILSCALE_V4, Policy::TAILSCALE_V6], true) &&
                !Policy::tailnetAddress($source) && !Policy::tailnetAddress($source, true)) {
                exit(64);
            }
            echo Diagnostics::resetTailnetStates($source) ? "ok\n" : "failed\n";
            break;
        case 'reload':
            $response = Resolver::command(['/usr/local/etc/rc.filter_configure', 'skip_alias']);
            if (!preg_match('/\bdone\.\s*$/', $response)) {
                throw new RuntimeException('Filter reload did not finish successfully.');
            }
            echo "ok\n";
            break;
        case 'post_install':
            Operations::exclusive(function () {
                try {
                    $before = new BlankVpn();
                    SmartRouting::snapshotLearned(Policy::effectiveRouting($before), SmartRouting::services($before));
                } catch (Throwable) {
                    syslog(LOG_WARNING, 'Blank VPN could not preserve learned destinations before managed-list migration.');
                }
                YouTubeRules::installBundled();
                NetflixRules::installBundled();
                ProxyCores::migrateLegacy();
                TorService::reconcileAccess();
                TorService::reconcileExitCountry();
                Operations::change(static function (BlankVpn $model): array {
                    ChinaRules::ensureList($model);
                    YouTubeRules::ensureList($model);
                    AppleRules::ensureList($model);
                    GoogleRules::ensureList($model);
                    NetflixRules::detachList($model);
                    SmartRouting::normalizeScopes($model);
                    return [];
                });
                $model = new BlankVpn();
                $settings = Policy::settings($model);
                try {
                    SmartRouting::snapshotLearned(Policy::effectiveRouting($model), SmartRouting::services($model));
                } catch (Throwable) {
                    syslog(LOG_WARNING, 'Blank VPN could not preserve learned destinations before upgrade.');
                }
                $tunnels = Policy::profiles($model) + NativeVpn::routes($model);
                $health = Firewall::health();
                $verified = Operations::discardUnverifiedTunnelProbes($health, $tunnels);
                if ($verified !== $health) {
                    Policy::writeState('health.json', json_encode($verified, JSON_THROW_ON_ERROR));
                }
                if (Policy::anyEnabled($settings) || $tunnels !== []) {
                    Operations::sync($model);
                }
                $bootOutput = Resolver::command(['/sbin/sysctl', '-n', 'kern.boottime'], false);
                if (preg_match('/\bsec\s*=\s*(\d+)/', $bootOutput, $bootMatch)) {
                    try {
                        SmartRouting::restoreLearned(Policy::effectiveRouting($model), SmartRouting::services($model),
                            (int)$bootMatch[1], true);
                    } catch (Throwable) {
                        syslog(LOG_WARNING, 'Blank VPN could not restore learned destinations after upgrade.');
                    }
                }
            });
            break;
        case 'maintain':
            Operations::exclusive(function () {
                TorService::reconcileAccess();
                TorService::reconcileExitCountry();
                $model = new BlankVpn();
                if (MullvadRecovery::due($model)) {
                    // A restored identity changed native WireGuard configuration.
                    // The next minute reads a fresh model and runtime snapshot.
                    return;
                }
                $settings = Policy::effectiveRouting($model);
                // The root maintenance worker can read PF directly, without an IPC timeout
                // masquerading as an empty ruleset and failing every tunnel health check.
                $loaded = Firewall::parseLoadedRules(Resolver::command(['/sbin/pfctl', '-sr']));
                Policy::refreshMacConflicts($model);
                $assignments = Policy::deviceAssignments($settings,
                    Policy::routingAssignments(Policy::assignments($model, true), new Diagnostics()));
                $bindings = DeviceBindings::pending($model, $loaded);
                $bindingsChanged = $bindings['reset'] !== [] || $bindings['changed'];
                ProxyCores::recover($model);
                $proxyRoutes = ProxyRuntime::routes($model);
                // The status file survives reboot, but its former active IDs do not
                // prove that their processes and TUN interfaces survived it.
                $recordedProxySet = array_fill_keys(ProxyRuntime::lastStatus()['active'], true);
                $readyProxies = [];
                foreach ($proxyRoutes as $route) {
                    if (isset($recordedProxySet[$route['id']]) && ProxyRuntime::ready($route)) {
                        $readyProxies[] = $route['id'];
                    }
                }
                $runningProxies = ProxyRuntime::reconcile($model, background: true)['active'];
                $onDemand = OnDemand::exits($model);
                $wireGuardProfiles = Policy::profiles($model);
                $wireGuardRuntime = $wireGuardProfiles === [] ? null : OnDemand::wireGuardRuntime();
                OnDemand::reconcileWireGuard($model, $onDemand, $wireGuardRuntime);
                $hourly = gmdate('i') === '00';
                if ($hourly) {
                    try {
                        Operations::pruneTableFiles();
                    } catch (RuntimeException) {
                        syslog(LOG_WARNING, 'Blank VPN could not check for obsolete firewall table files.');
                    }
                }
                if (!$settings['enabled']) {
                    if ($bindingsChanged || Operations::pathReloadPending()) {
                        Operations::reloadRoutingPaths($model, $settings, $assignments, $loaded, bindings: $bindings);
                    }
                    if ($hourly) {
                        Resolver::reconcile($model);
                        SmartRouting::pruneLearnedTables($settings, []);
                    }
                    ProxyCatalog::refreshDue(array_column($proxyRoutes, 'node'));
                    return;
                }
                $services = SmartRouting::services($model);
                if ($hourly) {
                    SmartRouting::expire($settings, $services);
                    try {
                        (new Mullvad())->relays();
                    } catch (Throwable) {
                        syslog(LOG_WARNING, 'Blank VPN could not refresh the Mullvad catalog.');
                    }
                }
                $runningProxySet = array_fill_keys($runningProxies, true);
                $previousProxySet = array_fill_keys($readyProxies, true);
                $forward = SmartRouting::forwardServices($settings, $services);
                $selected = Operations::policyProbeExits($settings, $assignments, $forward);
                $groupChoices = array_keys(array_intersect_key(RouteGroups::all($model), $selected));
                $activeGroupMembers = array_fill_keys(RouteGroups::activeIds($model, $groupChoices), true);
                $selected = array_fill_keys(RouteGroups::activeIds($model, array_keys($selected)), true);
                $repair = Operations::repairManagedWireGuard(
                    array_intersect_key($wireGuardProfiles, $selected), $wireGuardRuntime
                );
                if ($repair['repaired']) {
                    OnDemand::reconcileWireGuard($model, $onDemand);
                }
                $watchedExits = array_fill_keys(Operations::killSwitchProbeExits(
                    $settings, $assignments, $forward
                ), true);
                $watchedExits = array_fill_keys(RouteGroups::activeIds($model, array_keys($watchedExits)), true);
                $failedExits = [];
                $old = Firewall::health();
                $routes = Policy::routes($model, false);
                $health = array_intersect_key($old, $routes);
                // A firewall reload can run before native tunnels and proxy cores
                // become ready during boot. Rebuild policy once per boot after
                // reconciliation, even when the saved health has not changed.
                $bootOutput = Resolver::command(['/sbin/sysctl', '-n', 'kern.boottime'], false);
                $bootTime = preg_match('/\bsec\s*=\s*(\d+)/', $bootOutput, $bootMatch) === 1
                    ? (int)$bootMatch[1] : 0;
                $bootState = @file_get_contents(Policy::STATE_DIR . '/routing-boot.json');
                $bootRecorded = is_string($bootState) ? json_decode($bootState, true) : null;
                $bootReload = $bootTime > 0 && ($bootRecorded['boot'] ?? 0) !== $bootTime;
                $changed = $repair['repaired'] || array_diff_key($runningProxySet, $previousProxySet) !== [] ||
                    array_diff_key($previousProxySet, $runningProxySet) !== [] ||
                    $bootReload ||
                    @file_get_contents(Policy::STATE_DIR . '/local-networks') !==
                        implode("\n", Policy::localNetworks($settings)) . "\n";
                $nat = null;
                foreach ($routes as $id => $profile) {
                    if (!isset($selected[$id]) || !empty($profile['disabled'])) {
                        continue;
                    }
                    $rebuildProbePins = false;
                    $now = time();
                    $runtimeUnavailable = isset($repair['unavailable'][$id]);
                    if (!$runtimeUnavailable && isset($onDemand[$id]) &&
                        (($profile['kind'] ?? '') !== 'proxy' || isset($runningProxySet[$id]))) {
                        // A routed first packet starts the tunnel. An old probe failure
                        // must not prevent the client from reaching an idle exit again.
                        $changed = $changed || (($health[$id]['reachable'] ?? true) === false);
                        if (($profile['kind'] ?? '') === 'native' && ($health[$id]['source'] ?? null) !== $profile['address']) {
                            $changed = true;
                        }
                        $health[$id] = ['onDemand' => true];
                        if (($profile['kind'] ?? '') === 'native') {
                            $health[$id]['source'] = $profile['address'];
                        }
                        continue;
                    }
                    if ($runtimeUnavailable) {
                        // A confirmed missing or foreign instance invalidates an old
                        // positive probe even when the protected probe pins are absent.
                        $probe = ['reachable' => false];
                    } elseif (($profile['kind'] ?? '') === 'proxy') {
                        if ($profile['slot'] % 4 !== (int)gmdate('i') % 4 &&
                            !isset($activeGroupMembers[$id]) &&
                            isset($runningProxySet[$id], $previousProxySet[$id]) &&
                            empty($old[$id]['onDemand']) && ($old[$id]['reachable'] ?? true) !== false) {
                            continue;
                        }
                        $probe = ProxyRuntime::probe($profile);
                    } else {
                        $nat ??= Resolver::command(['/sbin/pfctl', '-sn']);
                        $targets = Firewall::probePathsInstalled($profile, $loaded, $nat);
                        $missingTargets = count($targets) < count(Policy::PROBE_TARGETS);
                        $recentHandshake = false;
                        $handshakeAt = 0;
                        if ($missingTargets && isset($watchedExits[$id]) &&
                            ($old[$id]['reachable'] ?? true) === false && isset($profile['peerKey'])) {
                            try {
                                $wireGuardStatus = WireGuard::status($profile);
                                $recentHandshake = $wireGuardStatus['status'] === 'recent handshake';
                                $handshakeAt = $recentHandshake ? (int)($wireGuardStatus['handshake'] ?? 0) : 0;
                            } catch (\Throwable) {
                                // The regular four-minute pin rebuild remains available.
                            }
                        }
                        // Rebuild on the next maintenance minute when a protected WireGuard peer
                        // reconnects. Until verified pins exist, all client traffic stays blocked.
                        $rebuildProbePins = ($profile['address'] ?? '') !== '' &&
                            Operations::probePinsNeedReload(count($targets), count(Policy::PROBE_TARGETS),
                                isset($watchedExits[$id]), ($old[$id]['reachable'] ?? true) === false,
                                $recentHandshake, (int)($old[$id]['probePinRebuildAt'] ?? 0), $now, $handshakeAt);
                        $changed = $changed || $rebuildProbePins;
                        $probe = ($profile['kind'] ?? '') === 'native'
                            ? WireGuard::probeSource($profile, $targets)
                            : WireGuard::probe($profile, $targets);
                    }
                    $observation = Operations::probeObservation(
                        $old[$id] ?? [], $profile, $probe['reachable'] ?? null,
                        $runtimeUnavailable || isset($watchedExits[$id]) || isset($activeGroupMembers[$id]), time()
                    );
                    if ($observation['health'] !== []) {
                        $health[$id] = $observation['health'];
                        if ($rebuildProbePins) {
                            $health[$id]['probePinRebuildAt'] = $now;
                        }
                    }
                    $changed = $changed || $observation['reload'];
                    if ($observation['failed']) {
                        $failedExits[] = $id;
                    }
                }
                if (array_intersect($failedExits, array_keys($activeGroupMembers)) !== []) {
                    // Publish the failed member before choosing the next one. A proxy
                    // group can then start its successor in this maintenance pass;
                    // the firewall still keeps the service guard until it is ready.
                    Policy::writeState('health.json', json_encode($health, JSON_THROW_ON_ERROR));
                    $nextMembers = RouteGroups::activeIds($model, $groupChoices);
                    if (array_intersect_key($proxyRoutes, array_fill_keys($nextMembers, true)) !== []) {
                        $nextProxies = ProxyRuntime::reconcile($model, background: true)['active'];
                        foreach (array_diff($nextProxies, $runningProxies) as $id) {
                            if (!isset($proxyRoutes[$id])) {
                                continue;
                            }
                            $probe = ProxyRuntime::probe($proxyRoutes[$id]);
                            $observation = Operations::probeObservation(
                                $old[$id] ?? [], $proxyRoutes[$id], $probe['reachable'] ?? null, true, time()
                            );
                            if ($observation['health'] !== []) {
                                $health[$id] = $observation['health'];
                            }
                        }
                    }
                }
                if ($changed || $bindingsChanged || Operations::pathReloadPending()) {
                    Operations::reloadRoutingPaths($model, $settings, $assignments, $loaded,
                        bindings: $bindings, failedExits: $failedExits, health: $health);
                    if ($bootReload) {
                        Policy::writeState('routing-boot.json', json_encode(['boot' => $bootTime], JSON_THROW_ON_ERROR));
                    }
                } else {
                    if ($health !== $old) {
                        Policy::writeState('health.json', json_encode($health, JSON_THROW_ON_ERROR));
                    }
                    Resolver::reconcile($model);
                }
                if ($hourly) {
                    SmartRouting::pruneLearnedTables($settings, $services);
                }
                try {
                    SmartRouting::restoreLearned($settings, $services, $bootTime);
                    SmartRouting::snapshotLearned($settings, $services);
                } catch (Throwable) {
                    syslog(LOG_WARNING, 'Blank VPN could not maintain its learned destination cache.');
                }
                // Restore saved exits and firewall policy before a boot-time subscription download.
                ProxyCatalog::refreshDue(array_column($proxyRoutes, 'node'));
            }, true);
            break;
        default:
            exit(64);
    }
} catch (Throwable) {
    syslog(LOG_ERR, 'Blank VPN maintenance could not finish.');
    exit(1);
}
