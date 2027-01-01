<?php

declare(strict_types=1);

namespace OPNsense\Core {
    final class Backend
    {
        public static array $interfaces = [];
        public static ?array $loaded = null;
        public static bool $failStateReset = false;
        public static array $resets = [];
        public static ?array $stateList = null;
        public static string $stateKillResponse = 'killed 1 state';
        public static array $stateKills = [];

        public function configdRun(string $action, bool $async, int $timeout): string
        {
            if (self::$loaded !== null) {
                if (in_array($action, ['blankvpn reload', 'blankvpn resolver'], true)) {
                    return 'ok';
                }
                if ($action === 'blankvpn loaded') {
                    return json_encode(self::$loaded, JSON_THROW_ON_ERROR);
                }
            }
            if ($action !== 'interface list ifconfig') {
                throw new \RuntimeException('Unexpected interface query.');
            }
            return json_encode(self::$interfaces, JSON_THROW_ON_ERROR);
        }

        public function configdpRun(string $action, array $args, bool $async, int $timeout): string
        {
            if ($action === 'filter list states' && self::$stateList !== null) {
                return json_encode(self::$stateList, JSON_THROW_ON_ERROR);
            }
            if ($action === 'filter kill state' && self::$stateList !== null) {
                self::$stateKills[] = $args;
                return self::$stateKillResponse;
            }
            if ($action !== 'blankvpn reset_ip' || self::$loaded === null) {
                throw new \RuntimeException('Unexpected firewall command.');
            }
            self::$resets[] = $args[0];
            return self::$failStateReset ? 'failed' : 'ok';
        }
    }

    final class Config
    {
        public static ?\SimpleXMLElement $fixture = null;

        public static function getInstance(): self
        {
            return new self();
        }

        public function object(): object
        {
            return self::$fixture ?? (object)['system' => (object)[]];
        }
    }
}

namespace OPNsense\BlankVpn {
    function is_dir(string $path): bool
    {
        return $path === Policy::STATE_DIR || \is_dir($path);
    }

    function fileperms(string $path): int|false
    {
        return $path === Policy::STATE_DIR ? 0700 : \fileperms($path);
    }

    function tempnam(string $path, string $prefix): string|false
    {
        return \tempnam($path === Policy::STATE_DIR ? sys_get_temp_dir() : $path, $prefix);
    }

    function rename(string $from, string $to): bool
    {
        if (dirname($to) === Policy::STATE_DIR) {
            $GLOBALS['policyFiles'][basename($to)] = file_get_contents($from);
            return unlink($from);
        }
        return \rename($from, $to);
    }

    function is_file(string $path): bool
    {
        return str_starts_with($path, Policy::STATE_DIR . '/custom-list-') || $path === Policy::STATE_DIR . '/health-reload'
            || $path === Policy::STATE_DIR . '/route-groups.json'
            || $path === Policy::STATE_DIR . '/route-group-recovery.json'
            ? isset($GLOBALS['policyFiles'][basename($path)]) : \is_file($path);
    }

    function file_get_contents(string $path, mixed ...$args): string|false
    {
        return str_starts_with($path, Policy::STATE_DIR . '/custom-list-') || $path === Policy::STATE_DIR . '/health-reload'
            || $path === Policy::STATE_DIR . '/route-groups.json'
            || $path === Policy::STATE_DIR . '/route-group-recovery.json'
            ? ($GLOBALS['policyFiles'][basename($path)] ?? false)
            : \file_get_contents($path, ...$args);
    }

    function unlink(string $path): bool
    {
        if ($path === Policy::STATE_DIR . '/health-reload') {
            unset($GLOBALS['policyFiles']['health-reload']);
            return true;
        }
        return \unlink($path);
    }

    final class BlankVpn
    {
        public object $settings;
        public object $services;
        private object $groupField;

        public function __construct()
        {
            $this->settings = new class {
                public function getNodeContent(): array
                {
                    return ['enabled' => '0', 'coverage' => 'network'];
                }
            };
            $this->services = (object)['service' => new class {
                public array $items = [];
                public function iterateItems(): array
                {
                    return $this->items;
                }
            }];
            $this->groupField = (object)['group' => new class {
                public array $items = [];
                public function iterateItems(): array { return $this->items; }
            }];
        }

        public function __get(string $name): mixed
        {
            return $name === 'groups' ? $this->groupField : null;
        }

        public function __isset(string $name): bool
        {
            return false;
        }
    }

    final class Diagnostics
    {
        public bool $reserved = true;

        public function hasReservation(string $interface, string $ip, string $mac): bool
        {
            return $this->reserved;
        }
    }
}

namespace OPNsense\Firewall {
    final class Plugin
    {
        public array $rules = [];
        public array $nat = [];
        public array $dns = [];
        public array $tables = [];

        public function registerFilterRule(int $priority, array $rule): void
        {
            $this->rules[$rule['label'] ?? 'match'] = $rule + ['priority' => $priority];
        }

        public function registerSourceNatRule(int $priority, array $rule): void
        {
            $this->nat[] = $rule + ['priority' => $priority];
        }

        public function registerDestinationNatRule(int $priority, array $rule): void
        {
            $this->dns[] = $rule + ['priority' => $priority];
        }

        public function registerTable(string $table, bool $persist, ?string $file = null): void
        {
            $this->tables[$table] = $persist;
        }

        public function getGateway(string $name): array
        {
            return match ($name) {
                'VPN' => ['interface' => 'wg0', 'proto' => 'inet', 'logic' => 'route-to wg0'],
                'NORD' => ['interface' => 'ovpnc1', 'proto' => 'inet', 'logic' => 'route-to ovpnc1'],
                'PROXY_SLOT_12' => ['proto' => 'inet', 'type' => 'group',
                    'logic' => 'route-to (tun212 198.19.254.50)'],
                'WAN_DHCP' => ['interface' => 'igb1', 'proto' => 'inet', 'logic' => 'route-to (igb1 203.0.113.1)'],
                default => []
            };
        }
    }
}

namespace {
    use OPNsense\BlankVpn\Diagnostics;
    use OPNsense\BlankVpn\BlankVpn;
    use OPNsense\BlankVpn\Firewall;
    use OPNsense\BlankVpn\NativeVpn;
    use OPNsense\BlankVpn\Operations;
    use OPNsense\BlankVpn\Policy;
    use OPNsense\BlankVpn\ProxyCatalog;
    use OPNsense\BlankVpn\RouteGroups;
    use OPNsense\BlankVpn\Resolver;
    use OPNsense\BlankVpn\SmartRouting;
    use OPNsense\BlankVpn\ListOverlap;
    use OPNsense\Firewall\Plugin;

    foreach (['Policy', 'DeviceIdentity', 'ChinaRules', 'YouTubeRules', 'RepositoryRules', 'AppleRules', 'GoogleRules', 'NetflixRules', 'NativeVpn', 'Resolver', 'SmartRouting', 'ProxyCatalog', 'RouteGroups', 'ProxyRuntime', 'WanEgress', 'Firewall', 'Operations'] as $file) {
        require __DIR__ . '/../src/opnsense/mvc/app/library/OPNsense/BlankVpn/' . $file . '.php';
    }

    function checkRouting(bool $value, string $message): void
    {
        if (!$value) {
            throw new RuntimeException($message);
        }
    }

    $appleDefaults = \OPNsense\BlankVpn\AppleRules::destinations();
    foreach (['aaplimg.com', 'apple-mapkit.com', 'apple.com', 'cdn-apple.com', 'mzstatic.com',
        '2403:300::/32', '2620:149::/32', '2a01:b740::/32'] as $entry) {
        checkRouting(in_array($entry, $appleDefaults, true), 'The built-in Apple list is missing ' . $entry);
    }
    checkRouting(!in_array('apple.cn', $appleDefaults, true),
        'China-specific Apple domains belong in China Rules, not the Apple default.');
    checkRouting(count(\OPNsense\BlankVpn\GoogleRules::destinations()) >= 1000 &&
        !in_array('youtube.com', \OPNsense\BlankVpn\GoogleRules::destinations(), true),
        'The Google default must load separately from YouTube.');

    function rejectRouting(callable $operation): void
    {
        try {
            $operation();
        } catch (DomainException) {
            return;
        }
        throw new RuntimeException('Expected invalid domain input to be rejected.');
    }

    $largeInput = implode("\n", array_map(static fn (int $n): string => 'site' . $n . '.example.net', range(1, 10000)));
    $largeDestinations = SmartRouting::destinations($largeInput);
    $largeReference = SmartRouting::storeDestinations($largeDestinations);
    checkRouting(str_starts_with($largeReference, '@custom-list:') &&
        SmartRouting::storedDestinations($largeReference) === $largeDestinations &&
        strlen($GLOBALS['policyFiles']['custom-list-' . substr($largeReference, 13) . '.txt.gz']) < strlen($largeInput),
        'A ten-thousand-entry custom list must survive private compressed storage without entering config.xml.');
    $largeService = ['id' => 'large-list', 'profile' => SmartRouting::BYPASS, 'domains' => $largeDestinations];
    $largeDirectives = SmartRouting::dnsDirectives(['large-list' => $largeService], []);
    checkRouting(count($largeDirectives) < 500 && str_contains(implode("\n", $largeDirectives), 'site10000.example.net'),
        'Large custom lists must render bounded, chunked dnsmasq directives.');
    rejectRouting(static fn () => SmartRouting::storedDestinations('@custom-list:' . str_repeat('0', 64)));
    $badDigest = str_repeat('1', 64);
    $GLOBALS['policyFiles']['custom-list-' . $badDigest . '.txt.gz'] = gzencode('damaged.example.net');
    rejectRouting(static fn () => SmartRouting::storedDestinations('@custom-list:' . $badDigest));
    rejectRouting(static fn () => SmartRouting::checkTotalDestinations([
        ['domains' => array_fill(0, SmartRouting::MAX_TOTAL_DESTINATIONS + 1, 'example.net')]
    ]));
    rejectRouting(static fn () => SmartRouting::checkTotalDestinations(array_fill(0, 3,
        ['domains' => array_fill(0, 50000, str_repeat('a', 250))]
    )));

    $globalLists = new BlankVpn();
    $legacyNode = static fn (string $scope, string $name) => new class ($scope, $name) {
        public function __construct(public string $scope, public string $name) {}
        public function getNodeContent(): array
        {
            return ['scope' => $this->scope, 'name' => $this->name,
                'profile' => 'vpn1', 'domains' => $this->name . '.example.com'];
        }
    };
    $globalLists->services->service->items = [
        'local-list' => $legacyNode('local', 'local'),
        'tailnet-list' => $legacyNode('tailscale', 'tailnet')
    ];
    $allLists = SmartRouting::services($globalLists);
    checkRouting($allLists['local-list']['scope'] === 'both' &&
        $allLists['tailnet-list']['scope'] === 'both' &&
        count(SmartRouting::forScope($allLists, 'local')) === count($allLists) &&
        count(SmartRouting::forScope($allLists, 'tailscale')) === count($allLists) &&
        SmartRouting::normalizeScopes($globalLists) &&
        $globalLists->services->service->items['local-list']->scope === 'both' &&
        $globalLists->services->service->items['tailnet-list']->scope === 'both' &&
        !SmartRouting::normalizeScopes($globalLists),
        'Legacy Local and Tailscale lists must become one global Multi-Path catalog.');
    $localGlobal = SmartRouting::forwardServices(['enabled' => true, 'coverage' => 'device',
        'smartInterfaces' => ['lan'], 'scope' => 'local'], $allLists);
    $tailnetGlobal = SmartRouting::forwardServices(['enabled' => true, 'coverage' => 'device',
        'smartInterfaces' => ['tailscale0'], 'scope' => 'tailscale'], $allLists);
    checkRouting(isset($localGlobal['local-list'], $localGlobal['tailnet-list']) &&
        isset($tailnetGlobal['local-list'], $tailnetGlobal['tailnet-list']),
        'Every saved list must be available to both Local and Tailscale Multi-Path policies.');

    $proxyGateway = new ReflectionMethod(Firewall::class, 'gatewayAvailable');
    $slot12 = ['kind' => 'proxy', 'owned' => true, 'gateway' => 'PROXY_SLOT_12',
        'interface' => 'tun212', 'peer' => '198.19.254.50'];
    checkRouting($proxyGateway->invoke(null, new Plugin(), $slot12) &&
        !$proxyGateway->invoke(null, new Plugin(), array_replace($slot12, ['interface' => 'tun208'])) &&
        !$proxyGateway->invoke(null, new Plugin(), array_replace($slot12, ['owned' => false])),
        'A ready saved proxy in slot 12 must have a usable gateway; test slots and unowned exits must not.');
    $verifyTunnelPass = new ReflectionMethod(Firewall::class, 'verifyTunnelPass');
    $verifyTunnelPass->invoke(null, ['proxy' => ['action' => 'pass', 'gateway' => 'tun212',
        'tag' => 'blankvpn_tunnel_only']], 'proxy');
    try {
        $verifyTunnelPass->invoke(null, ['proxy' => ['action' => 'pass', 'gateway' => 'tun208',
            'tag' => 'blankvpn_tunnel_only']], 'proxy');
        checkRouting(false, 'A test slot must not pass the protected route verification.');
    } catch (RuntimeException $error) {
        checkRouting(str_contains($error->getMessage(), 'not pinned'),
            'An unrelated tunnel must fail the protected route verification.');
    }

    \OPNsense\Core\Config::$fixture = new SimpleXMLElement(<<<'XML'
        <opnsense><interfaces>
          <lan><enable>1</enable><if>igc1</if><ipaddr>192.168.2.1</ipaddr><subnet>24</subnet><ipaddrv6>track6</ipaddrv6></lan>
          <opt1><enable>1</enable><if>vlan1</if><ipaddr>10.12.0.1</ipaddr><subnet>24</subnet><ipaddrv6>2001:db8:99::1</ipaddrv6><subnetv6>64</subnetv6></opt1>
          <opt2><enable>1</enable><if>igc2</if><ipaddr>dhcp</ipaddr><ipaddrv6>none</ipaddrv6></opt2>
          <wan><enable>1</enable><if>igc0</if><ipaddr>dhcp</ipaddr><ipaddrv6>dhcp6</ipaddrv6></wan>
        </interfaces></opnsense>
        XML);
    \OPNsense\Core\Backend::$interfaces = [
        'igc1' => ['ipv6' => [
            ['ipaddr' => 'fe80::1%igc1', 'subnetbits' => 64],
            ['ipaddr' => '2001:db8:12::1', 'subnetbits' => 64],
            ['ipaddr' => '2001:db8:12::2', 'subnetbits' => 64]
        ]],
        'igc0' => ['ipv6' => [['ipaddr' => '2001:db8:ffff::1', 'subnetbits' => 64]]]
    ];
    checkRouting(Policy::segmentNetworks(['lan', 'opt1']) === [
        '192.168.2.0/24', '2001:db8:12::/64', '10.12.0.0/24', '2001:db8:99::/64'
    ], 'Session resets must include the current tracked IPv6 prefix and static prefixes.');
    \OPNsense\Core\Backend::$stateList = ['total_entries' => 3, 'details' => [
        ['src_addr' => '203.0.113.9', 'nat_addr' => '192.168.2.20',
            'dst_addr' => '1.1.1.1', 'dst_port' => 443,
            'id' => '0123456789abcdef/89abcdef'],
        ['src_addr' => '192.168.2.20', 'dst_addr' => '192.168.2.30', 'dst_port' => 443,
            'id' => '1111111111111111/11111111'],
        ['src_addr' => '100.100.1.2', 'dst_addr' => '1.1.1.1', 'dst_port' => 443,
            'id' => '2222222222222222/22222222']
    ]];
    Operations::resetSegments(['lan'], ['localNetworks' => []]);
    checkRouting(\OPNsense\Core\Backend::$stateKills === [['0123456789abcdef', '89abcdef']],
        'Whole-Network activation closes the existing LAN internet state only, preserving local and Tailscale states.');
    \OPNsense\Core\Backend::$stateKillResponse = 'killed 0 states';
    Operations::resetSegments(['lan'], ['localNetworks' => []]);
    \OPNsense\Core\Backend::$stateKillResponse = 'invalid response';
    try {
        Operations::resetSegments(['lan'], ['localNetworks' => []]);
        throw new LogicException('An unverified PF state reset must fail.');
    } catch (RuntimeException $error) {
        checkRouting(str_contains($error->getMessage(), 'could not be reset'),
            'Reject a malformed state reset response.');
    }
    $deviceStates = ['total_entries' => 5, 'details' => [
        ['src_addr' => '203.0.113.9', 'nat_addr' => '192.168.2.20',
            'dst_addr' => '1.1.1.1', 'dst_port' => 443,
            'id' => 'aaaaaaaaaaaaaaaa/aaaaaaaa'],
        ['src_addr' => '203.0.113.9', 'nat_addr' => '192.168.2.21',
            'dst_addr' => '1.1.1.1', 'dst_port' => 443,
            'id' => 'bbbbbbbbbbbbbbbb/bbbbbbbb'],
        ['src_addr' => '127.0.0.1', 'nat_addr' => '192.168.2.20',
            'dst_addr' => '192.168.2.1', 'dst_port' => 53,
            'id' => 'cccccccccccccccc/cccccccc'],
        ['src_addr' => '192.168.2.20', 'dst_addr' => '192.168.2.1', 'dst_port' => 22,
            'id' => 'dddddddddddddddd/dddddddd'],
        ['src_addr' => '100.100.1.2', 'dst_addr' => '1.1.1.1', 'dst_port' => 443,
            'id' => 'eeeeeeeeeeeeeeee/eeeeeeee']
    ]];
    $selectDeviceStates = new ReflectionMethod(Operations::class, 'scopedStateIds');
    checkRouting($selectDeviceStates->invoke(null, $deviceStates, ['192.168.2.20/32'],
        ['192.168.2.0/24', Policy::TAILSCALE_V4]) === [
            ['aaaaaaaaaaaaaaaa', 'aaaaaaaa'], ['cccccccccccccccc', 'cccccccc']
        ], 'A device policy reset closes its translated internet and DNS sessions without touching another device, local SSH, or Tailscale.');
    try {
        Operations::resetManagedSource('100.109.125.31');
        throw new LogicException('The LAN reset must not touch Tailscale management.');
    } catch (InvalidArgumentException $error) {
        checkRouting(str_contains($error->getMessage(), 'Tailscale'),
            'Tailscale states use their dedicated reset path.');
    }
    \OPNsense\Core\Backend::$stateList = null;
    \OPNsense\Core\Backend::$stateKills = [];
    $pathSettings = [
        'enabled' => true, 'coverage' => 'network', 'networkMode' => 'full_multi',
        'networkKillSwitch' => true, 'networkProfile' => 'base',
        'interfaces' => ['lan', 'opt1'], 'smartInterfaces' => ['lan', 'opt1']
    ];
    $offCycle = gmmktime(0, 1, 0, 12, 2, 2026);
    checkRouting(Operations::probePinsNeedReload(0, 2, true, true, true, 0, $offCycle) &&
        !Operations::probePinsNeedReload(0, 2, true, true, false, 0, $offCycle) &&
        !Operations::probePinsNeedReload(0, 2, false, true, true, 0, $offCycle) &&
        !Operations::probePinsNeedReload(2, 2, true, true, true, 0, $offCycle) &&
        !Operations::probePinsNeedReload(0, 2, true, true, true, $offCycle - 60, $offCycle) &&
        Operations::probePinsNeedReload(0, 2, true, true, true, $offCycle - 60, $offCycle, $offCycle - 30) &&
        !Operations::probePinsNeedReload(0, 2, true, true, true, $offCycle - 60, $offCycle, $offCycle - 120) &&
        Operations::probePinsNeedReload(0, 2, false, false, false, 0, $offCycle + 180),
        'A protected peer with a new handshake rebuilds missing probe pins next minute without repeated reloads.');
    $direct = ['action' => 'pass', 'gateway' => 'igb1'];
    $vpn = ['action' => 'pass', 'gateway' => 'wg0'];
    $guard = ['action' => 'block'];
    $lanPath = Policy::marker('device', 'network:lan');
    $vlanPath = Policy::marker('device', 'network:opt1');
    $outage = Policy::marker('kill_outage', 'network:lan:inet');
    $legacyBypass = Policy::marker('bypass', 'lan:inet:static');
    $beforePaths = [$lanPath => $vpn, $vlanPath => $vpn, $legacyBypass => $direct];
    $afterPaths = [$outage => $guard, $vlanPath => $vpn, $legacyBypass => $direct];
    checkRouting(Operations::killSwitchStateScopes($pathSettings, [], [], $beforePaths, $afterPaths)
        === ['192.168.2.0/24', '2001:db8:12::/64'],
        'Closing a base tunnel or upgrading older Bypass states resets only the affected managed segment.');
    checkRouting(Operations::killSwitchStateScopes($pathSettings, [], [], $afterPaths, $afterPaths, ['base'])
        === ['192.168.2.0/24', '2001:db8:12::/64'],
        'An observed outage reaps old states even when a native reload already installed its guard.');
    checkRouting(Operations::killSwitchStateScopes($pathSettings, [], [], $afterPaths, $afterPaths, ['unrelated']) === [],
        'A different exit failure must not reset a protected scope already blocking during its own outage.');
    checkRouting(Operations::killSwitchStateScopes($pathSettings, [], [], $afterPaths, $afterPaths) === [],
        'An unchanged active kill switch must leave unrelated states alone.');
    $serviceMarker = Policy::marker('service', 'video:lan');
    $videoService = [['id' => 'video', 'profile' => 'new-exit']];
    $oldService = ['id' => 'video', 'domains' => ['video.example'], 'profile' => 'old-exit'];
    $newService = array_replace($oldService, ['profile' => 'new-exit']);
    checkRouting(Operations::secureServiceSwitch([$oldService, $newService]) &&
        !Operations::secureServiceSwitch([$oldService, array_replace($newService, ['domains' => ['other.example']])]) &&
        !Operations::secureServiceSwitch([$oldService, array_replace($newService, ['profile' => SmartRouting::BYPASS])]) &&
        !Operations::secureServiceSwitch([$oldService, array_replace($newService, ['profile' => ''])]),
        'Only an assigned secure-to-secure service switch may preserve existing sessions.');
    $samePathRoutes = [
        'video-one' => ['id' => 'video-one', 'interface' => 'tun213'],
        'group-video' => ['id' => 'video-one', 'interface' => 'tun213'],
        'video-two' => ['id' => 'video-two', 'interface' => 'tun212']
    ];
    $groupSelection = array_replace($oldService, ['profile' => 'group-video']);
    $individualSelection = array_replace($oldService, ['profile' => 'video-one']);
    checkRouting(Operations::sameServicePath([$individualSelection, $groupSelection], $samePathRoutes) &&
        !Operations::sameServicePath([$newService, $groupSelection], $samePathRoutes) &&
        !Operations::sameServicePath([$individualSelection,
            array_replace($groupSelection, ['domains' => ['other.example']])], $samePathRoutes) &&
        !Operations::sameServicePath([$individualSelection,
            array_replace($groupSelection, ['profile' => SmartRouting::BYPASS])], $samePathRoutes),
        'Selecting a group already using the installed exit saves without rebuilding routes.');
    checkRouting(Operations::killSwitchStateScopes($pathSettings, [], $videoService,
        [$serviceMarker => $vpn], [$serviceMarker => ['action' => 'pass', 'gateway' => 'tun212']]) === [],
        'A secure Multi-Path destination switch must preserve active sessions for Local clients.');
    checkRouting(Operations::killSwitchStateScopes($pathSettings, [], $videoService,
        [$serviceMarker => $vpn], [$serviceMarker => $guard]) === ['192.168.2.0/24', '2001:db8:12::/64'],
        'A fail-closed Multi-Path destination switch must reset prior sessions.');
    $groupVideo = [['id' => 'video', 'profile' => 'group-video']];
    $groupSettings = array_replace($pathSettings, ['routeGroups' => [
        'group-video' => ['members' => ['video-one', 'video-two']]
    ]]);
    checkRouting(Operations::killSwitchStateScopes($groupSettings, [], $groupVideo,
        [$serviceMarker => $vpn], [$serviceMarker => ['action' => 'pass', 'gateway' => 'tun212']],
        ['video-one']) === ['192.168.2.0/24', '2001:db8:12::/64'] &&
        Operations::killSwitchStateScopes($groupSettings, [], $groupVideo,
            [$serviceMarker => $vpn], [$serviceMarker => $vpn], ['unrelated']) === [],
        'An observed group member failure resets Whole-Network Multi-Path sessions without touching unrelated exits.');
    $withoutBypass = array_diff_key($afterPaths, [$legacyBypass => true]);
    checkRouting(Operations::killSwitchStateScopes($pathSettings, [], [], $afterPaths, $withoutBypass)
        === ['192.168.2.0/24', '2001:db8:12::/64'],
        'Upgrading a protected segment must drop previously admitted Bypass states even if its outage guard was active.');
    \OPNsense\Core\Backend::$loaded = $afterPaths;
    \OPNsense\Core\Backend::$failStateReset = true;
    try {
        Operations::reloadRoutingPaths(new BlankVpn(), $pathSettings, [], $beforePaths);
        throw new LogicException('The simulated firewall connection reset must fail.');
    } catch (RuntimeException $error) {
        checkRouting(str_contains($error->getMessage(), 'reset previous connections') && Operations::pathReloadPending(),
            'A failed state reset must retain the initial routing-path snapshot.');
    }
    \OPNsense\Core\Backend::$failStateReset = false;
    \OPNsense\Core\Backend::$resets = [];
    Operations::reloadRoutingPaths(new BlankVpn(), $pathSettings, [], $afterPaths);
    checkRouting(\OPNsense\Core\Backend::$resets === ['192.168.2.0/24', '2001:db8:12::/64'] &&
        !Operations::pathReloadPending(), 'Retry must reap states even if the desired guard is already loaded.');
    \OPNsense\Core\Backend::$loaded = null;
    $deviceSettings = array_replace($pathSettings, ['coverage' => 'device', 'interfaces' => ['lan', 'opt1', 'tailscale0']]);
    $deviceRows = [
        'lan-device' => ['interface' => 'lan', 'ip' => '192.168.2.9', 'ipv6' => '2001:db8:12::9', 'mode' => 'full'],
        'vlan-device' => ['interface' => 'opt1', 'ip' => '10.12.0.4', 'mode' => 'full'],
        'peer' => ['kind' => 'tailnet', 'interface' => 'tailscale0', 'ip' => '100.100.10.4', 'ipv6' => 'fd7a:115c:a1e0::4'],
    ];
    $tailSettings = array_replace($deviceSettings, ['interfaces' => ['tailscale0'],
        'smartInterfaces' => ['tailscale0']]);
    $tailService = [['id' => 'video', 'profile' => 'new-exit']];
    $tailMarker = Policy::marker('service', 'video:tailscale0');
    $multiPeer = array_replace($deviceRows['peer'], ['mode' => 'full_multi', 'killSwitch' => '1']);
    checkRouting(Operations::killSwitchStateScopes($tailSettings, ['peer' => $multiPeer], $tailService,
        [$tailMarker => $vpn], [$tailMarker => ['action' => 'pass', 'gateway' => 'tun212']]) === [],
        'A secure Multi-Path destination switch must preserve Tailscale client sessions.');
    checkRouting(Operations::killSwitchStateScopes($tailSettings, ['peer' => $multiPeer], $tailService,
        [$tailMarker => $vpn], [$tailMarker => $guard]) === ['100.100.10.4', 'fd7a:115c:a1e0::4'],
        'A fail-closed Tailscale service change must reset prior peer sessions.');
    $groupLocalSettings = array_replace($deviceSettings, ['routeGroups' => $groupSettings['routeGroups']]);
    $groupLocalDevice = array_replace($deviceRows['lan-device'],
        ['mode' => 'full_multi', 'profile' => 'base', 'killSwitch' => '1']);
    checkRouting(Operations::killSwitchStateScopes($groupLocalSettings,
        ['lan-device' => $groupLocalDevice], $groupVideo,
        [$serviceMarker => $vpn], [$serviceMarker => ['action' => 'pass', 'gateway' => 'tun212']],
        ['video-one']) === ['192.168.2.9', '2001:db8:12::9'],
        'A failed Multi-Path group member resets the assigned local device.');
    $groupTailSettings = array_replace($tailSettings, ['routeGroups' => $groupSettings['routeGroups']]);
    checkRouting(Operations::killSwitchStateScopes($groupTailSettings, ['peer' => $multiPeer], $groupVideo,
        [$tailMarker => $vpn], [$tailMarker => ['action' => 'pass', 'gateway' => 'tun212']],
        ['video-one']) === ['100.100.10.4', 'fd7a:115c:a1e0::4'],
        'A failed Multi-Path group member resets the assigned Tailscale peer.');
    $devicePath = Policy::marker('device', 'lan-device');
    checkRouting(Operations::killSwitchStateScopes($deviceSettings, $deviceRows, [], [$devicePath => $vpn], [])
        === ['192.168.2.9', '2001:db8:12::9'], 'An individual failover resets only that device’s known addresses.');
    checkRouting(Operations::killSwitchStateScopes($deviceSettings, $deviceRows, [], [], [
        Policy::marker('kill_unbound_v4', 'lan') => $guard,
        Policy::marker('kill_interface_v6', 'opt1') => $guard
    ]) === ['192.168.2.0/24', '2001:db8:99::/64'],
        'Unresolved DHCP and shared IPv6 guards reset only their affected interfaces and address families.');
    checkRouting(Operations::killSwitchStateScopes($deviceSettings, $deviceRows, [], [], [
        Policy::marker('kill_outage', 'peer:inet6') => $guard
    ]) === ['100.100.10.4', 'fd7a:115c:a1e0::4'], 'A native Tailscale outage resets exact peer addresses.');
    $monitoredServices = [['profile' => 'override'], ['profile' => 'base']];
    checkRouting(Operations::killSwitchProbeExits($pathSettings, [], $monitoredServices) === ['base', 'override'] &&
        Operations::killSwitchProbeExits(array_replace($pathSettings, ['networkMode' => 'full']), [], $monitoredServices)
            === ['base'] &&
        Operations::killSwitchProbeExits(array_replace($pathSettings, ['networkKillSwitch' => false]), [], $monitoredServices)
            === [], 'Probe failures promptly enforce the chosen protected base and relevant service exits.');
    $peerRule = array_replace($deviceRows['peer'], ['mode' => 'full', 'profile' => 'peer-exit', 'killSwitch' => '1']);
    checkRouting(Operations::killSwitchProbeExits($deviceSettings, [$peerRule], $monitoredServices) === ['peer-exit'] &&
        Operations::killSwitchProbeExits($deviceSettings, [array_replace($peerRule, ['paused' => '1'])], $monitoredServices)
            === [], 'A paused peer must not make an unrelated exit fail closed.');
    $wrongInterface = array_replace($peerRule, ['interface' => 'opt99', 'profile' => 'other-device']);
    $unbound = array_replace($peerRule, ['ip' => '', 'profile' => 'unbound-device']);
    $failover = array_replace($peerRule, ['profile' => 'primary', 'backup' => 'backup', 'failure' => 'backup', 'killSwitch' => '0']);
    checkRouting(array_keys(Operations::policyProbeExits($deviceSettings,
        [$peerRule, $wrongInterface, $unbound, $failover], $monitoredServices)) ===
            ['override', 'base', 'peer-exit', 'primary', 'backup'],
        'Periodic probes use in-scope active device and service exits only, including explicit failover.');
    $tableCache = new ReflectionMethod(Operations::class, 'tableCacheName');
    checkRouting($tableCache->invoke(null, 'bvi_' . str_repeat('0', 24)) &&
        $tableCache->invoke(null, substr(Policy::marker('src', 'lan'), 0, 31)) &&
        !$tableCache->invoke(null, 'bvs_' . str_repeat('0', 24)) &&
        !$tableCache->invoke(null, 'proxy-catalog.json'),
        'Firewall cache cleanup must target static plugin table files only.');
    $local = Policy::localNetworks(['localNetworks' => []]);
    checkRouting(in_array('2001:db8:12::/64', $local, true) &&
        !in_array('2001:db8:ffff::/64', $local, true), 'Keep the tracked LAN prefix local and exclude WAN IPv6.');
    rejectRouting(fn () => Policy::segmentNetworks(['opt2']));
    \OPNsense\Core\Config::$fixture->interfaces->lan->ipaddrv6 = 'idassoc6';
    \OPNsense\Core\Backend::$interfaces['igc1']['ipv6'] = [];
    checkRouting(Policy::segmentNetworks(['lan']) === ['192.168.2.0/24'],
        'A tracked LAN without a delegated prefix must still be usable for IPv4.');
    unset(\OPNsense\Core\Backend::$interfaces['igc1']);
    rejectRouting(fn () => Policy::segmentNetworks(['lan']));
    \OPNsense\Core\Config::$fixture = null;

    $domains = SmartRouting::domains("NETFLIX.com, *.netflix.com.\n*.nflxvideo.net");
    checkRouting($domains === ['netflix.com', 'nflxvideo.net'], 'Normalize suffixes and deduplicate the apex.');
    $fileDomains = SmartRouting::domains("\xEF\xBB\xBF# Domains\r\n*.netflix.com, Nflxvideo.net # streaming\r\n");
    checkRouting($fileDomains === $domains, 'Plain text and CSV imports must accept BOM, comments and wildcards.');
    $largeList = array_map(static fn (int $n): string => "service{$n}.example.com", range(1, 1000));
    checkRouting(SmartRouting::domains(implode("\n", $largeList)) === $largeList, 'Accept a 1,000-domain list.');
    checkRouting(count(SmartRouting::domains(implode("\n", [...$largeList, 'extra.example.com']))) === 1001,
        'Custom lists must accept more than the former 1,000-entry limit.');
    rejectRouting(fn () => SmartRouting::domains(implode("\n", array_map(
        static fn (int $n): string => "service{$n}.example.com", range(1, SmartRouting::MAX_DOMAINS + 1)
    ))));
    checkRouting(SmartRouting::matches('a.b.netflix.com', 'netflix.com'), 'Match multiple subdomain levels.');
    checkRouting(!SmartRouting::matches('fakenetflix.com', 'netflix.com'), 'Require a DNS label boundary.');
    $china = SmartRouting::domains(".CN, *.cn.\n.cn");
    checkRouting($china === ['.cn'] && SmartRouting::domains(implode("\n", $china)) === $china,
        'Top-level suffixes must deduplicate and survive saving and reloading.');
    checkRouting(SmartRouting::matches('sub.example.cn', '.cn') &&
        !SmartRouting::matches('example.cn.com', '.cn') && !SmartRouting::matches('examplecn', '.cn'),
        'Match only the final DNS label for a top-level suffix.');
    foreach (['com', '.arpa', '*.local', '*.localhost', '*.*.cn', 'http://netflix.com', '*foo.netflix.com', '127.0.0.1', 'opnsense.home.arpa', 'x.local'] as $invalid) {
        rejectRouting(fn () => SmartRouting::domains($invalid));
    }
    $service = ['id' => 'streaming', 'name' => 'Netflix', 'profile' => 'jp', 'domains' => $domains];
    $services = ['streaming' => $service];
    rejectRouting(fn () => SmartRouting::checkOverlap($services, '', ['a.netflix.com']));
    SmartRouting::checkOverlap($services, 'streaming', ['a.netflix.com']);
    SmartRouting::checkOverlap($services, '', ['fakenetflix.com']);
    rejectRouting(fn () => SmartRouting::checkOverlap(
        ['child' => array_replace($service, ['domains' => ['a.netflix.com']])], '', ['netflix.com']
    ));
    try {
        SmartRouting::checkOverlap(['netflix' => array_replace($service,
            ['domains' => ['netflix.co.uk', 'netflix.uk']])], 'british', ['.uk', 'co.uk'], 'British TV');
        throw new RuntimeException('Expected British TV to overlap Netflix.');
    } catch (ListOverlap $error) {
        checkRouting(count($error->details) === 2 &&
            $error->details[0]['list'] === 'British TV' && $error->details[0]['entry'] === '.uk' &&
            $error->details[0]['otherList'] === 'Netflix' &&
            $error->details[1]['entry'] === 'co.uk' &&
            $error->details[1]['otherEntry'] === 'netflix.co.uk',
            'Overlap details must identify both British entries and the competing Netflix rules.');
    }

    $chinaService = ['china' => array_replace($service, ['id' => 'china', 'domains' => $china])];
    rejectRouting(fn () => SmartRouting::checkOverlap($chinaService, '', ['example.cn']));
    rejectRouting(fn () => SmartRouting::checkOverlap(
        ['child' => array_replace($service, ['domains' => ['example.cn']])], '', $china
    ));
    SmartRouting::checkOverlap($chinaService, '', ['example.cn.com']);

    $mixedEntries = SmartRouting::destinations("*.Example.com, *.cn, 203.0.113.8, 198.51.100.89/24\n2001:DB8::1, 2001:db8:10::b/48\n198.51.100.0/24");
    $managedAdded = SmartRouting::managedEdits("extra.example.com, 198.51.100.1/32");
    $managedRemoved = SmartRouting::managedEdits("old.example.com");
    checkRouting(SmartRouting::applyManagedEdits(['old.example.com', 'base.example.com'],
        $managedAdded, $managedRemoved) === ['base.example.com', 'extra.example.com', '198.51.100.1/32'],
        'Built-in list edits must keep the base, add entries and remove exact entries.');
    checkRouting(SmartRouting::managedEdits('') === [], 'An empty built-in edit must be valid.');
    rejectRouting(fn () => SmartRouting::managedEdits(implode(',', array_map(
        static fn (int $n): string => "edit{$n}.example.com", range(1, 1001)))));
    checkRouting($mixedEntries === [
        'example.com', '.cn', '203.0.113.8/32', '198.51.100.0/24', '2001:db8::1/128', '2001:db8:10::/48'
    ] && SmartRouting::destinations(implode(',', $mixedEntries)) === $mixedEntries,
        'Canonicalize bare addresses and prefixes, deduplicate network ranges, and keep exact wildcard semantics.');
    foreach (['*.example.*', '203.0.113.0/33', '2001:db8::/129', '0.0.0.0/0', '::/0', 'fe80::1%lan',
        '198.51.100.3/24/2', 'https://example.com/path'] as $invalid) {
        rejectRouting(fn () => SmartRouting::destinations($invalid));
    }
    $staticService = array_replace($service, ['id' => 'fixed', 'domains' => ['198.51.100.0/24', '2001:db8::/32']]);
    $staticServices = ['fixed' => $staticService];
    rejectRouting(fn () => SmartRouting::checkOverlap($staticServices, '', ['198.51.100.1/32']));
    try {
        SmartRouting::checkOverlap($staticServices, '', ['198.51.100.1/32'], 'British TV');
        throw new RuntimeException('Expected the IP range overlap to be reported.');
    } catch (ListOverlap $error) {
        checkRouting($error->details[0]['kind'] === 'IP range' &&
            $error->details[0]['entry'] === '198.51.100.1/32' &&
            $error->details[0]['otherEntry'] === '198.51.100.0/24',
            'IP overlap details must identify both ranges.');
    }
    rejectRouting(fn () => SmartRouting::checkOverlap($staticServices, '', ['198.51.100.0/23']));
    rejectRouting(fn () => SmartRouting::checkOverlap($staticServices, '', ['2001:db8:ffff:ffff:ffff:ffff:ffff:ffff/128']));
    SmartRouting::checkOverlap($staticServices, '', ['198.51.101.0/24', '2001:db9::/32']);
    SmartRouting::checkOverlap($staticServices, 'fixed', ['198.51.100.0/24']);
    SmartRouting::checkOverlap($staticServices, '', ['example.com']);
    $table = SmartRouting::table($service);
    checkRouting(strlen($table) <= 31, 'PF table name must fit the native limit.');
    checkRouting($table === SmartRouting::table(array_replace($service, ['domains' => array_reverse($domains)])), 'Table identity is independent of domain order.');
    checkRouting($table === SmartRouting::table(array_replace($service, ['profile' => 'ca'])),
        'Changing exits retains the learned destinations for the same domain list.');
    checkRouting($table !== SmartRouting::table(array_replace($service, ['domains' => ['different.example']])),
        'Changing domains starts a new learned destination table.');
    $profiles = ['jp' => [
        'id' => 'jp', 'address' => '10.64.0.9/32', 'dns' => ['10.64.0.1', 'fd00::1'],
        'owned' => true, 'gateway' => 'VPN', 'interface' => 'wg0', 'logicalInterface' => 'opt1',
        'dnsPort' => 46651
    ]];
    $probe = Policy::marker('probe', 'jp' . Policy::PROBE_IP);
    $alternateTarget = array_keys(Policy::PROBE_TARGETS)[1];
    $alternateProbe = Policy::marker('probe', 'jp' . $alternateTarget);
    $probeOnly = new Plugin();
    (new ReflectionMethod(Firewall::class, 'registerProfile'))->invoke(null, $probeOnly, $profiles['jp'], false);
    $subscription = Policy::marker('subscribe', 'jp');
    checkRouting(array_keys($probeOnly->rules) === [$subscription, $subscription . '_block',
        $probe, $probe . '_block', $alternateProbe, $alternateProbe . '_block'] &&
        $probeOnly->rules[$subscription]['gateway'] === 'VPN' &&
        $probeOnly->rules[$subscription . '_block']['type'] === 'block',
        'A VPN test while routing is off installs two independent probes and a guarded subscription path.');
    checkRouting(count($probeOnly->nat) === count(Policy::PROBE_TARGETS), 'Install one source NAT exception per probe.');
    foreach ($probeOnly->nat as $index => $exception) {
        checkRouting($exception['nonat'] === true && $exception['priority'] < 100 && !isset($exception['interface']) &&
            $exception['from'] === '10.64.0.9' && $exception['to'] === array_keys(Policy::PROBE_TARGETS)[$index] &&
            $exception['ipprotocol'] === 'inet' && $exception['protocol'] === 'tcp' &&
            $exception['dstport'] === (string)Policy::PROBE_PORT,
            'The exact probe bypasses source NAT before manual and automatic WAN rules on all interfaces.');
    }
    $withDns = new Plugin();
    (new ReflectionMethod(Firewall::class, 'registerProfile'))->invoke(null, $withDns, $profiles['jp'], true);
    $shared = $profiles['jp'] + ['peerKey' => 'remote-relay'];
    $sharedRules = new Plugin();
    (new ReflectionMethod(Firewall::class, 'registerProfile'))->invoke(null, $sharedRules, $shared, true);
    $probeRange = Resolver::probeSourcePorts($shared);
    $dnsRange = Resolver::dnsSourcePorts($shared);
    checkRouting(($sharedRules->rules[$probe]['from_port'] ?? '') === implode(':', $probeRange) &&
        ($sharedRules->rules[Policy::marker('dns_out', 'jp10.64.0.1')]['from_port'] ?? '') === implode(':', $dnsRange),
        'Shared-key router probes and provider DNS must use profile-specific source ports.');
    $sourceBoundRules = "pass out quick route-to (wg0 ?) inet proto tcp from 10.64.0.9 port {$probeRange[0]}:{$probeRange[1]} to " .
        Policy::PROBE_IP . " port = https flags S/SA keep state label \"$probe\"\n" .
        "block drop out quick inet proto tcp from 10.64.0.9 port {$probeRange[0]}:{$probeRange[1]} to " .
        Policy::PROBE_IP . " port = https label \"{$probe}_block\"\n";
    checkRouting(Firewall::probePathsInstalled($shared, Firewall::parseLoadedRules($sourceBoundRules),
        'no nat inet proto tcp from 10.64.0.9 to ' . Policy::PROBE_IP . " port = https\n") === [Policy::PROBE_IP],
        'Only a loaded matching source-port route can verify a shared-key exit.');
    $dnsNat = array_values(array_filter($withDns->nat, static fn (array $rule): bool =>
        ($rule['dstport'] ?? '') === '53'));
    checkRouting(count($dnsNat) === 1 && $dnsNat[0]['nonat'] === true &&
        $dnsNat[0]['priority'] < 100 && !isset($dnsNat[0]['interface']) &&
        $dnsNat[0]['from'] === '10.64.0.9' && $dnsNat[0]['to'] === '10.64.0.1' &&
        $dnsNat[0]['ipprotocol'] === 'inet' && $dnsNat[0]['protocol'] === 'tcp/udp',
        'Provider DNS must keep its tunnel source before WAN NAT, for UDP and TCP only at port 53.');
    foreach ([$probe => Policy::PROBE_IP, $alternateProbe => $alternateTarget] as $label => $destination) {
        foreach ([$label, $label . '_block'] as $rule) {
            checkRouting($probeOnly->rules[$rule]['from'] === '10.64.0.9' &&
                $probeOnly->rules[$rule]['direction'] === 'out' && $probeOnly->rules[$rule]['to'] === $destination,
                'Each router probe and guard uses the exact tunnel source and intended destination.');
        }
    }
    $probeRules = "pass out quick route-to (wg0 ?) inet proto tcp from 10.64.0.9 to " . Policy::PROBE_IP .
        " port = https flags S/SA keep state label \"$probe\"\n";
    $primaryGuard = "block drop out quick inet proto tcp from 10.64.0.9 to " . Policy::PROBE_IP .
        " port = https label \"{$probe}_block\"\n";
    $alternateRules = "pass out quick route-to (wg0 ?) inet proto tcp from 10.64.0.9 to $alternateTarget port = 443 " .
        "flags S/SA keep state label \"$alternateProbe\"\n" .
        "block drop out quick inet proto tcp from 10.64.0.9 to $alternateTarget port = 443 label \"{$alternateProbe}_block\"\n";
    $primaryNoNat = 'no nat inet proto tcp from 10.64.0.9 to ' . Policy::PROBE_IP . " port = https\n";
    $alternateNoNat = "no nat inet proto tcp from 10.64.0.9 to $alternateTarget port = 443\n";
    $probePaths = static fn (string $rules, string $nat): array =>
        Firewall::probePathsInstalled($profiles['jp'], Firewall::parseLoadedRules($rules), $nat);
    checkRouting($probePaths($probeRules, $primaryNoNat) === [], 'A manual exit test requires a fallback guard.');
    checkRouting($probePaths($probeRules . $primaryGuard, '') === [],
        'A loaded pass and fallback block cannot verify the path if source NAT can change the probe source.');
    checkRouting($probePaths($probeRules . $primaryGuard, $primaryNoNat) === [Policy::PROBE_IP],
        'The original protected test path keeps its label during upgrades.');
    $bothProbeRules = $probeRules . $primaryGuard . $alternateRules;
    checkRouting($probePaths($bothProbeRules, $primaryNoNat . $alternateNoNat) === array_keys(Policy::PROBE_TARGETS),
        'A protected source can test both configured HTTPS endpoints.');
    foreach ([
        str_replace($alternateTarget, '192.0.2.20', $alternateRules),
        str_replace('wg0', 'igc0', $alternateRules),
        str_replace('port = 443', 'port = 53', $alternateRules),
        str_replace('out quick', 'in quick', $alternateRules),
        str_replace('block drop out quick', 'block drop out', $alternateRules),
    ] as $misconfiguredAlternate) {
        checkRouting($probePaths($probeRules . $primaryGuard . $misconfiguredAlternate, $primaryNoNat . $alternateNoNat) === [Policy::PROBE_IP],
            'A mismatched alternate rule cannot authorize a probe.');
    }
    foreach ([
        str_replace('no nat', 'no nat on wg0', $alternateNoNat),
        str_replace('10.64.0.9', '10.64.0.8', $alternateNoNat),
        str_replace($alternateTarget, '192.0.2.20', $alternateNoNat),
        str_replace('port = 443', 'port = 53', $alternateNoNat),
        str_replace('proto tcp', 'proto udp', $alternateNoNat),
    ] as $misconfiguredNoNat) {
        checkRouting($probePaths($bothProbeRules, $primaryNoNat . $misconfiguredNoNat) === [Policy::PROBE_IP],
            'A different source, destination, port, protocol or egress-specific NAT exception is insufficient.');
    }
    checkRouting(SmartRouting::dnsDirectives($chinaService, $profiles) === [
        'ipset=/cn/' . SmartRouting::table($chinaService['china']), 'server=/cn/10.64.0.1@10.64.0.9'
    ], 'Compile a top-level suffix to label-boundary DNS learning and tunnel forwarding.');
    $directives = SmartRouting::dnsDirectives($services, $profiles);
    checkRouting(in_array('ipset=/netflix.com/' . $table, $directives, true), 'Learn from apex and wildcard DNS.');
    checkRouting(in_array('server=/nflxvideo.net/10.64.0.1@10.64.0.9', $directives, true), 'Send matched DNS through the chosen tunnel source.');
    checkRouting(in_array('local=/netflix.com/', SmartRouting::dnsDirectives($services, []), true), 'A missing profile must not send matched DNS to native upstream.');

    $settings = ['enabled' => true, 'interfaces' => ['lan'], 'smartInterfaces' => ['lan'], 'strictInterfaces' => []];
    $drafts = ['draft' => array_replace($service, ['profile' => ''])];
    checkRouting(SmartRouting::boundServices($drafts) === [] &&
        !SmartRouting::active($settings, $drafts) && SmartRouting::dnsDirectives($drafts, $profiles) === [],
        'A saved list without an exit must not generate DNS routes or activate routing.');
    $interfaces = ['lan' => ['if' => 'igb0']];
    $compileSmart = new ReflectionMethod(Firewall::class, 'registerSmartRoutes');
    $good = new Plugin();
    $compileSmart->invoke(null, $good, $settings, $interfaces, $services, $profiles, []);
    $pass = $good->rules[Policy::marker('service', 'streaming:lan')];
    $block = $good->rules[Policy::marker('service_guard', 'streaming:lan')];
    checkRouting($pass['gateway'] === 'VPN' && $pass['skip_rules_gw_down'], 'Matched IPv4 must use a usable WireGuard gateway.');
    checkRouting($block['priority'] > $pass['priority'] && $block['ipprotocol'] === 'inet46', 'Install a destination block after the VPN-only pass.');
    $smartScope = Policy::marker('smart_scope', 'lan');
    $combinedScope = Policy::marker('combined_scope', 'lan');
    checkRouting($good->rules[$smartScope]['quick'] === false && $good->rules[$smartScope]['to_not'], 'Local exceptions must not short-circuit the service rules.');
    checkRouting($good->nat[0]['to'] === '<' . $table . '>' && $good->nat[0]['from'] === 'lan', 'Scope Multi-Path NAT by destination and source network.');
    checkRouting(count($good->dns) === 2, 'Capture regular DNS over IPv4 and IPv6 on the selected interface.');
    foreach ($good->dns as $redirect) {
        checkRouting($redirect['to'] === 'any' && $redirect['to_port'] === '53',
            'The OPNsense forward rule must match destination port 53, not the client source port.');
    }
    $nativeDns = new Plugin();
    (new ReflectionMethod(Firewall::class, 'bypassSmartDns'))->invoke(null, $nativeDns, 'lan', '192.168.2.20', 'inet');
    checkRouting($nativeDns->dns[0]['to'] === 'any' && $nativeDns->dns[0]['to_port'] === '53',
        'The DNS bypass exception must also match the destination port.');
    $down = new Plugin();
    $compileSmart->invoke(null, $down, $settings, $interfaces, $services, $profiles, ['jp' => ['reachable' => false]]);
    checkRouting(!isset($down->rules[Policy::marker('service', 'streaming:lan')]) &&
        isset($down->rules[Policy::marker('service_guard', 'streaming:lan')]), 'Keep the block when the service exit is down.');

    $static = new Plugin();
    $compileSmart->invoke(null, $static, $settings, $interfaces, $staticServices, $profiles, []);
    $staticTable = SmartRouting::addressTable($staticService);
    $staticPass = $static->rules[Policy::marker('service', 'fixed:lan')];
    $staticGuard = $static->rules[Policy::marker('service_guard', 'fixed:lan')];
    checkRouting($staticPass['to'] === '<' . $staticTable . '>' && $staticPass['ipprotocol'] === 'inet' &&
        $staticPass['gateway'] === 'VPN' && $staticGuard['ipprotocol'] === 'inet46' &&
        $staticGuard['priority'] > $staticPass['priority'] && $static->nat[0]['to'] === $staticPass['to'] &&
        $staticPass['tagged'] === $static->rules[$smartScope]['tag'] && $static->rules[$smartScope]['to_not'] &&
        $GLOBALS['policyFiles'][$staticTable] === "198.51.100.0/24\n2001:db8::/32\n" &&
        $static->dns === [] && SmartRouting::dnsDirectives($staticServices, $profiles) === [],
        'Seed fixed IPv4 and IPv6 destinations without DNS; route IPv4 and reject IPv6 and unavailable exits.');
    $staticDown = new Plugin();
    $compileSmart->invoke(null, $staticDown, $settings, $interfaces, $staticServices, $profiles,
        ['jp' => ['reachable' => false]]);
    checkRouting(!isset($staticDown->rules[Policy::marker('service', 'fixed:lan')]) &&
        isset($staticDown->rules[Policy::marker('service_guard', 'fixed:lan')]) && $staticDown->nat === [],
        'Guard the static destination when the exit goes offline.');
    $mixed = array_replace($service, ['id' => 'mixed', 'domains' => ['example.com', '203.0.113.8/32']]);
    $mixedServices = ['mixed' => $mixed];
    $mixedCompile = new Plugin();
    $compileSmart->invoke(null, $mixedCompile, $settings, $interfaces, $services + $mixedServices, $profiles, []);
    $mixedPass = $mixedCompile->rules[Policy::marker('service', 'mixed:lan')];
    $mixedDns = $mixedCompile->rules[Policy::marker('service_dns', 'mixed:lan')];
    $learned = new ReflectionMethod(SmartRouting::class, 'learnedTables');
    checkRouting($mixedPass['priority'] < $pass['priority'] && $mixedDns['priority'] > $mixedPass['priority'] &&
        $mixedDns['to'] === '<' . SmartRouting::table($mixed) . '>' &&
        $mixedPass['to'] === '<' . SmartRouting::addressTable($mixed) . '>' &&
        $learned->invoke(null, $settings, $mixedServices + $staticServices) === ['mixed' => SmartRouting::table($mixed)] &&
        SmartRouting::table($mixed) === SmartRouting::table(array_replace($mixed, ['domains' => ['example.com']])) &&
        SmartRouting::dnsDirectives($mixedServices, $profiles) === [
            'ipset=/example.com/' . SmartRouting::table($mixed), 'server=/example.com/10.64.0.1@10.64.0.9'
        ], 'Fixed IPs take precedence over learned addresses and retain separate, non-expiring tables.');
    $networkSettings = $settings + [
        'coverage' => 'network', 'networkMode' => 'full', 'networkProfile' => 'jp', 'tailscaleInterfaces' => []
    ];
    $network = new ReflectionMethod(Firewall::class, 'registerNetworkPolicy');
    $whole = new Plugin();
    $network->invoke(null, $whole, $networkSettings, $interfaces, $profiles, []);
    $networkPass = $whole->rules[Policy::marker('device', 'network:lan')];
    $networkBlock = $whole->rules[Policy::marker('kill', 'network:lan')];
    checkRouting($networkPass['gateway'] === 'VPN' && $networkPass['priority'] < $networkBlock['priority'] &&
        $networkBlock['from'] === 'any' && $networkBlock['to_not'] && $whole->nat[0]['from'] === 'lan',
        'Whole-Network coverage needs a gateway pass, LAN-scoped NAT and an internet guard.');
    $default = new Plugin();
    $exclude = 'blankvpn_df_' . str_repeat('a', 19);
    $network->invoke(null, $default, $networkSettings, $interfaces, $profiles, [], [], false,
        ['lan' => $exclude], 'default');
    $defaultPass = $default->rules[Policy::marker('device', 'default:lan')];
    $defaultGuard = $default->rules[Policy::marker('kill', 'default:lan')];
    checkRouting($defaultPass['from'] === '<' . $exclude . '>' && $defaultPass['from_not'] &&
        $defaultGuard['from'] === '<' . $exclude . '>' && $defaultGuard['from_not'] &&
        $default->dns[0]['from'] === 'any' && $default->dns[0]['priority'] === 70,
        'Default Connection excludes saved device addresses and runs DNS redirection after individual rules.');
    $defaultBlocked = new Plugin();
    $network->invoke(null, $defaultBlocked, array_replace($networkSettings, ['networkMode' => 'blocked']),
        $interfaces, $profiles, [], [], false, ['lan' => $exclude], 'default');
    checkRouting(($defaultBlocked->rules[Policy::marker('blocked_tailnet', 'default:lan:inet')]['from_not'] ?? false) &&
        ($defaultBlocked->rules[Policy::marker('kill', 'default:lan')]['from_not'] ?? false),
        'Default Block Internet guards exclude explicit device rules.');
    $wholeBackup = new Plugin();
    $networkBackupSettings = array_replace($networkSettings, ['networkBackupProfile' => 'us']);
    $backupProfiles = $profiles + ['us' => array_replace($profiles['jp'], [
        'id' => 'us', 'kind' => 'native', 'gateway' => 'NORD', 'interface' => 'ovpnc1', 'logicalInterface' => 'opt2'
    ])];
    $network->invoke(null, $wholeBackup, $networkBackupSettings, $interfaces, $backupProfiles,
        ['jp' => ['reachable' => false]]);
    checkRouting(($wholeBackup->rules[Policy::marker('device', 'network:lan')]['gateway'] ?? '') === 'NORD',
        'Whole-Network coverage selects its configured backup when the primary exit probe fails.');
    $wholeBackupDown = new Plugin();
    $network->invoke(null, $wholeBackupDown, $networkBackupSettings, $interfaces, $backupProfiles,
        ['jp' => ['reachable' => false], 'us' => ['reachable' => false]]);
    checkRouting(!isset($wholeBackupDown->rules[Policy::marker('device', 'network:lan')]) &&
        isset($wholeBackupDown->rules[Policy::marker('kill', 'network:lan')]),
        'Whole-Network Kill Switch blocks when both the primary and backup exit fail.');
    $groupUuid = '3f785570-f1fc-4212-918f-4747deadbeef';
    $groupId = 'group-' . $groupUuid;
    $groupModel = new BlankVpn();
    $groupModel->groups->group->items[$groupUuid] = new class {
        public function getNodeContent(): array
        {
            return ['name' => 'USA', 'members' => json_encode(['jp', 'us'], JSON_THROW_ON_ERROR)];
        }
    };
    checkRouting(!isset($groupModel->groups) &&
        (RouteGroups::all($groupModel)[$groupId]['name'] ?? '') === 'USA',
        'Read groups from the OPNsense model even when magic-property isset reports false.');
    $torGroupRejected = false;
    try {
        RouteGroups::validate('Tor group', ['proxy-tor'], [
            'proxy-tor' => ['node' => ProxyCatalog::torId(), 'kind' => 'proxy']
        ]);
    } catch (\DomainException $error) {
        $torGroupRejected = str_contains($error->getMessage(), 'independent route');
    }
    checkRouting($torGroupRejected, 'Tor cannot be saved as a Group Lists member.');
    checkRouting(RouteGroups::hasConfiguredMember(['myst-one', 'myst-two'], [
        'myst-one' => ['kind' => 'proxy', 'proxyDns' => 47201],
        'myst-two' => ['kind' => 'proxy', 'proxyDns' => 47202]
    ], static fn (array $route): bool => ($route['proxyDns'] ?? 0) === 47202) &&
        !RouteGroups::hasConfiguredMember(['myst-one'], [
            'myst-one' => ['kind' => 'proxy', 'proxyDns' => 47201]
        ], static fn (array $route): bool => false),
        'A Mysterium proxy group can be selected when a later saved member is configured despite an earlier outage.');
    $mystMembers = ['myst-one', 'myst-two', 'myst-three'];
    $mystRoutes = array_fill_keys($mystMembers, ['kind' => 'proxy', 'proxyDns' => 47201]);
    checkRouting(RouteGroups::nextUsable($mystMembers, $mystRoutes,
        ['myst-one' => ['reachable' => false]], 'myst-one') === 'myst-two' &&
        RouteGroups::nextUsable($mystMembers, $mystRoutes,
            ['myst-one' => ['reachable' => true]], 'myst-two') === 'myst-two' &&
        RouteGroups::nextUsable($mystMembers, $mystRoutes,
            ['myst-one' => ['reachable' => false], 'myst-two' => ['reachable' => false]], 'myst-two') === 'myst-three',
        'A Mysterium group advances past failed nodes and holds the working node until it fails.');
    checkRouting(!SmartRouting::needsOverlapCheck(
        ['profile' => 'first', 'domains' => ['example.com'], 'scope' => 'both'], 'second', ['example.com']) &&
        SmartRouting::needsOverlapCheck(
            ['profile' => 'first', 'domains' => ['example.com'], 'scope' => 'both'], 'bypass', ['example.com']) &&
        SmartRouting::needsOverlapCheck(
            ['profile' => 'first', 'domains' => ['example.com'], 'scope' => 'both'], 'second', ['other.example']) &&
        !SmartRouting::needsOverlapCheck(
            ['profile' => 'first', 'domains' => ['example.com'], 'scope' => 'both'], 'second',
            ['other.example'], true) &&
        SmartRouting::needsOverlapCheck(
            ['profile' => 'first', 'domains' => ['example.com'], 'scope' => 'both'], 'bypass',
            ['other.example'], true),
        'Changing only a bound Multi-Path server skips repeated overlap scans while changed routes or entries remain checked.');
    $groupHealth = ['jp' => ['reachable' => false]];
    $groupRoute = RouteGroups::aliases($groupModel, $backupProfiles, $groupHealth, false, false)[$groupId] ?? [];
    $groupPolicies = $backupProfiles + [$groupId => $groupRoute];
    $groupNetwork = new Plugin();
    $network->invoke(null, $groupNetwork,
        array_replace($networkSettings, ['networkProfile' => $groupId]), $interfaces, $groupPolicies, $groupHealth);
    checkRouting(($groupRoute['id'] ?? '') === 'us' &&
        ($groupNetwork->rules[Policy::marker('device', 'network:lan')]['gateway'] ?? '') === 'NORD',
        'An ordered server group advances from its failed first member and routes Whole-Network traffic through the next member.');
    $recoveryProbe = RouteGroups::aliases($groupModel, $backupProfiles,
        ['jp' => ['reachable' => false], 'us' => ['reachable' => false]], false, false)[$groupId] ?? [];
    checkRouting(($recoveryProbe['id'] ?? '') === 'jp',
        'When every group member is down, recovery starts with the first saved member.');
    $fiveMembers = ['one', 'two', 'three', 'four', 'five'];
    $fiveRoutes = array_fill_keys($fiveMembers, ['owned' => true]);
    $fiveHealth = [];
    foreach ($fiveMembers as $index => $member) {
        $fiveHealth[$member] = ['reachable' => false, 'checkedAt' => 100 + $index];
    }
    $fiveHealth['one']['reachable'] = true;
    checkRouting(RouteGroups::nextUsable($fiveMembers, $fiveRoutes, $fiveHealth, 'one') === 'one',
        'A healthy group member stays selected.');
    for ($index = 0; $index < count($fiveMembers) - 1; $index++) {
        $fiveHealth[$fiveMembers[$index]]['reachable'] = false;
        $fiveHealth[$fiveMembers[$index + 1]]['reachable'] = true;
        checkRouting(RouteGroups::nextUsable($fiveMembers, $fiveRoutes, $fiveHealth,
            $fiveMembers[$index]) === $fiveMembers[$index + 1],
            'A failed group member advances to the next saved member.');
    }
    $fiveHealth['five']['reachable'] = false;
    checkRouting(RouteGroups::nextUsable($fiveMembers, $fiveRoutes, $fiveHealth, 'five') === null,
        'The group has no usable member after all five fail.');
    $previousProbe = [];
    for ($index = 0; $index < count($fiveMembers); $index++) {
        $candidate = RouteGroups::recoveryCandidate($fiveMembers, $fiveHealth, 'five', $previousProbe);
        checkRouting($candidate === $fiveMembers[$index],
            'Recovery checks follow saved order even when earlier health timestamps differ.');
        $previousProbe = ['member' => $candidate, 'checkedAt' => $fiveHealth[$candidate]['checkedAt']];
        checkRouting(RouteGroups::recoveryCandidate($fiveMembers, $fiveHealth, 'five', $previousProbe) === $candidate,
            'A failed candidate stays selected until its health check runs.');
        $fiveHealth[$candidate]['checkedAt'] = 105 + $index;
    }
    checkRouting(RouteGroups::recoveryCandidate($fiveMembers, $fiveHealth, 'five', $previousProbe) === 'one',
        'Recovery checks wrap to the first member after a full failed pass.');
    $GLOBALS['policyFiles']['route-groups.json'] = json_encode([$groupId => 'us'], JSON_THROW_ON_ERROR);
    $allFailed = ['jp' => ['reachable' => false, 'checkedAt' => 100],
        'us' => ['reachable' => false, 'checkedAt' => 200]];
    $firstProbe = RouteGroups::aliases($groupModel, $backupProfiles, $allFailed)[$groupId] ?? [];
    $stillFirst = RouteGroups::aliases($groupModel, $backupProfiles, $allFailed)[$groupId] ?? [];
    $allFailed['jp']['checkedAt'] = 300;
    $secondProbe = RouteGroups::aliases($groupModel, $backupProfiles, $allFailed)[$groupId] ?? [];
    checkRouting(($firstProbe['id'] ?? '') === 'jp' && ($stillFirst['id'] ?? '') === 'jp' &&
        ($secondProbe['id'] ?? '') === 'us',
        'Persisted recovery waits for an actual probe before advancing to the next member.');
    RouteGroups::resetActive($groupId);
    checkRouting(!isset(json_decode($GLOBALS['policyFiles']['route-group-recovery.json'] ?? '{}', true)[$groupId]),
        'Editing a group clears its recovery cursor as well as its active member.');
    unset($GLOBALS['policyFiles']['route-groups.json'], $GLOBALS['policyFiles']['route-group-recovery.json']);
    $allGroupDown = ['jp' => ['reachable' => false], 'us' => ['reachable' => false]];
    $downAlias = RouteGroups::aliases($groupModel, $backupProfiles, $allGroupDown, false, false)[$groupId] ?? [];
    $blockedGroup = new Plugin();
    $network->invoke(null, $blockedGroup,
        array_replace($networkSettings, ['networkProfile' => $groupId]), $interfaces,
        $backupProfiles + [$groupId => $downAlias], $allGroupDown);
    checkRouting(!isset($blockedGroup->rules[Policy::marker('device', 'network:lan')]) &&
        isset($blockedGroup->rules[Policy::marker('kill_outage', 'network:lan:inet')]),
        'A protected group blocks public traffic while every member is unavailable.');
    checkRouting(RouteGroups::nextUsable(['jp', 'us'], $backupProfiles, [], 'us') === 'us',
        'A recovered earlier server must not displace the currently selected healthy group member.');
    checkRouting(RouteGroups::nextUsable(['jp', 'us'], $backupProfiles,
        ['us' => ['reachable' => false]], 'us') === 'jp',
        'A failed current group member advances to the next healthy server in saved order.');
    checkRouting(RouteGroups::nextUsable(['jp', 'us'], $backupProfiles,
        ['jp' => ['reachable' => false], 'us' => ['reachable' => false]], 'jp') === null,
        'A group with no reachable servers stays unavailable for Kill Switch handling.');
    $wholeDown = new Plugin();
    $network->invoke(null, $wholeDown, $networkSettings, $interfaces, $profiles, ['jp' => ['reachable' => false]]);
    checkRouting(!isset($wholeDown->rules[Policy::marker('device', 'network:lan')]) &&
        isset($wholeDown->rules[Policy::marker('kill', 'network:lan')],
            $wholeDown->rules[Policy::marker('kill_v6', 'network:lan')]) && $wholeDown->nat === [],
        'A VPN outage under Whole-Network coverage blocks both address families without WAN fallback.');
    $networkOutage = Policy::marker('kill_outage', 'network:lan:inet');
    $networkOutage6 = Policy::marker('kill_outage', 'network:lan:inet6');
    $withoutKill = array_replace($networkSettings, ['networkKillSwitch' => false]);
    $bypassList = ['china' => array_replace($chinaService['china'], ['profile' => SmartRouting::BYPASS])];
    $bypassTable = SmartRouting::bypassTable($bypassList);
    checkRouting(SmartRouting::activeServices($withoutKill, $bypassList + $services) === $bypassList &&
        SmartRouting::activeServices($settings, $bypassList + $services) === $services + $bypassList,
        'A single-tunnel network uses Bypass, and device coverage can use Bypass with other Multi-Path lists.');
    checkRouting(SmartRouting::dnsDirectives($bypassList, $profiles, ['9.9.9.9@203.0.113.11']) === [
        'ipset=/cn/' . $bypassTable, 'server=/cn/9.9.9.9@203.0.113.11'
    ] && SmartRouting::dnsDirectives($bypassList, $profiles) === [
        'ipset=/cn/' . $bypassTable, 'local=/cn/'
    ], 'Resolve Bypass suffixes over explicit WAN DNS or suppress them if WAN DNS cannot be reached.');
    $nested = array_replace($service, ['id' => 'nested', 'domains' => ['youtube.com.cn', '.cn', 'cn.com']]);
    $nestedDirectives = SmartRouting::dnsDirectives(['nested' => $nested] + $bypassList,
        $profiles, ['9.9.9.9@203.0.113.11']);
    checkRouting($nestedDirectives === [
        'ipset=/cn.com/' . SmartRouting::table($nested), 'server=/cn.com/10.64.0.1@10.64.0.9',
        'ipset=/cn/' . $bypassTable, 'server=/cn/9.9.9.9@203.0.113.11'
    ], 'An equal or broader Bypass suffix overrides the VPN DNS list on DNS label boundaries.');
    $wan = [
        'inet' => ['gateway' => 'WAN_DHCP', 'address' => '203.0.113.11', 'logicalInterface' => 'wan', 'interface' => 'igb1'],
        'inet6' => ['gateway' => 'WAN_DHCP6', 'address' => '2001:db8:1::1', 'logicalInterface' => 'wan', 'interface' => 'igb1']
    ];
    $compileBypass = new ReflectionMethod(Firewall::class, 'registerBypass');
    $withBypass = new Plugin();
    $network->invoke(null, $withBypass, $withoutKill, $interfaces, $profiles, [], $wan, true);
    $compileBypass->invoke(null, $withBypass, $withoutKill, $interfaces, $bypassList, [], $wan, [], new Diagnostics());
    $tag = $withBypass->rules[Policy::marker('bypass_default', 'lan:inet')];
    $directMarker = Policy::marker('bypass', 'lan:inet:learned');
    $directGuard = Policy::marker('bypass_guard', 'lan:inet:learned');
    $direct = $withBypass->rules[$directMarker];
    $vpn = $withBypass->rules[Policy::marker('device', 'network:lan')];
    $guard = $withBypass->rules[Policy::marker('kill', 'network:lan')];
    $stun = $withBypass->rules[Policy::marker('stun', 'network:lan:19302:19309')];
    checkRouting($stun['type'] === 'pass' && $stun['gateway'] === 'VPN' &&
        $stun['protocol'] === 'tcp/udp' && $stun['to_port'] === '19302:19309' &&
        $stun['priority'] < $direct['priority'] &&
        $withBypass->rules[Policy::marker('stun_v6', 'network:lan:19302:19309')]['type'] === 'block',
        'STUN uses the selected base exit before a broad Google Bypass and cannot escape over IPv6.');
    checkRouting($tag['type'] === 'match' && !$tag['quick'] && $tag['to_not'] &&
        $tag['to'] === '<' . Policy::COMBINED_LOCAL_TABLE . '>' && $tag['tag'] === $direct['tagged'] &&
        $direct['type'] === 'pass' && $direct['quick'] && $direct['gateway'] === 'WAN_DHCP' &&
        $direct['to'] === '<' . $bypassTable . '>' && $direct['priority'] < $withBypass->rules[$directGuard]['priority'] &&
        $withBypass->rules[$directGuard]['priority'] < $vpn['priority'] && $vpn['priority'] < $guard['priority'] &&
        count($withBypass->dns) === 2 && $withBypass->dns[0]['local-port'] === (string)$profiles['jp']['dnsPort'],
        'Bypass chooses the carrier WAN before the default VPN and its guard, and DNS classification works in both families.');
    $wanDns = new ReflectionMethod(Firewall::class, 'registerWanDns');
    $wanDns->invoke(null, $withBypass, $wan);
    $dnsId = '9.9.9.9:203.0.113.11';
    $dnsPass = $withBypass->rules[Policy::marker('wan_dns', $dnsId)];
    $dnsGuard = $withBypass->rules[Policy::marker('wan_dns_guard', $dnsId)];
    checkRouting($dnsPass['direction'] === 'out' && $dnsPass['gateway'] === 'WAN_DHCP' &&
        $dnsPass['from'] === '203.0.113.11' && $dnsPass['to'] === '9.9.9.9' &&
        $dnsPass['to_port'] === '53' && $dnsPass['priority'] < $dnsGuard['priority'] && $dnsGuard['type'] === 'block',
        'Only the specific router-originated WAN DNS connection uses the early output route and guard.');
    $withBypassDown = new Plugin();
    $withKill = array_replace($networkSettings, ['networkKillSwitch' => true]);
    $network->invoke(null, $withBypassDown, $withKill, $interfaces, $profiles,
        ['jp' => ['reachable' => false]], $wan, true);
    $compileBypass->invoke(null, $withBypassDown, $withKill, $interfaces, $bypassList, [], $wan, [], new Diagnostics());
    checkRouting(isset($withBypassDown->rules[$directMarker]) &&
        isset($withBypassDown->rules[$networkOutage], $withBypassDown->rules[$networkOutage6]) &&
        $withBypassDown->rules[$directMarker]['priority'] < $withBypassDown->rules[$networkOutage]['priority'] &&
        $withBypassDown->rules[Policy::marker('stun', 'network:lan:19302:19309')]['type'] === 'block' &&
        array_column($withBypassDown->dns, 'local-port') === array_fill(0, 2, (string)Resolver::LOCAL_PORT),
        'An explicit Bypass rule precedes the outage guard while other traffic remains blocked.');
    $mixedBypass = ['china' => array_replace($bypassList['china'], ['domains' => ['.cn', '198.51.100.0/24']])];
    $withMixedBypass = new Plugin();
    $compileBypass->invoke(null, $withMixedBypass, $withoutKill, $interfaces, $mixedBypass,
        [], ['inet' => $wan['inet']], [], new Diagnostics());
    $fixedDirect = $withMixedBypass->rules[Policy::marker('bypass', 'lan:inet:static')];
    $ipv6Guard = $withMixedBypass->rules[Policy::marker('bypass_guard', 'lan:inet6:learned')];
    checkRouting($fixedDirect['to'] === '<' . SmartRouting::bypassAddressTable($mixedBypass) . '>' &&
        $withMixedBypass->rules[$directMarker]['to'] === '<' . $bypassTable . '>' &&
        $ipv6Guard['type'] === 'block' && !isset($withMixedBypass->rules[Policy::marker('bypass', 'lan:inet6:learned')]),
        'Bypass accepts both CIDR and learned addresses and blocks its matches if no native gateway exists.');
    $managedForward = [
        \OPNsense\BlankVpn\YouTubeRules::ID => ['id' => \OPNsense\BlankVpn\YouTubeRules::ID,
            'profile' => 'jp', 'domains' => ['198.51.100.0/24']],
        \OPNsense\BlankVpn\NetflixRules::ID => ['id' => \OPNsense\BlankVpn\NetflixRules::ID,
            'profile' => 'jp', 'domains' => ['203.0.113.0/24']],
    ];
    $managedExclusions = SmartRouting::managedForwardExclusions($managedForward);
    $withManagedBypass = new Plugin();
    $compileBypass->invoke(null, $withManagedBypass, $withoutKill, $interfaces, $bypassList,
        $managedForward, $wan, [], new Diagnostics());
    $managedBypassTable = SmartRouting::bypassTable($bypassList, $managedExclusions);
    $managedBypassData = $GLOBALS['policyFiles'][$managedBypassTable] ?? '';
    checkRouting($managedExclusions === ['198.51.100.0/24', '203.0.113.0/24'] &&
        $managedBypassTable === SmartRouting::bypassTable($bypassList) &&
        isset($withManagedBypass->tables[$managedBypassTable]) &&
        str_contains($managedBypassData, "!198.51.100.0/24\n") &&
        str_contains($managedBypassData, "!203.0.113.0/24\n"),
        'Managed streaming destinations must be excluded from broad direct Bypass tables.');
    $countRows = new ReflectionMethod(SmartRouting::class, 'countLearnedRows');
    checkRouting($countRows->invoke(null,
        ['china' => [$managedBypassTable => true], 'streaming' => ['bvs_1234567890abcdef12345678' => true],
            'unknown' => ['bvs_abcdef1234567890abcdef12' => true]],
        [$managedBypassTable => ['count' => 3], 'bvs_1234567890abcdef12345678' => ['count' => 3]],
        count($managedExclusions)) === ['china' => 1, 'streaming' => 3, 'unknown' => null],
        'Static PF exclusions must not appear as DNS-learned addresses.');
    $wholeFallback = new Plugin();
    $network->invoke(null, $wholeFallback, $networkSettings + ['networkKillSwitch' => false],
        $interfaces, $profiles, ['jp' => ['reachable' => false]], $wan);
    $fallbackMarker = Policy::marker('wan_fallback', 'network:lan:inet');
    checkRouting($wholeFallback->rules[$fallbackMarker]['gateway'] === 'WAN_DHCP' &&
        $wholeFallback->rules[$fallbackMarker]['priority'] < $wholeFallback->rules[Policy::marker('kill', 'network:lan')]['priority'] &&
        array_column($wholeFallback->dns, 'local-port') === array_fill(0, 2, (string)Resolver::FALLBACK_PORT),
        'Disabling the network Kill Switch opens a validated native WAN path and uses native WAN DNS when the sole tunnel is down.');

    $liveHealth = ['jp' => ['probeSucceeded' => true, 'checkedAt' => time(), 'reachable' => true]];
    $wholeMulti = array_replace($networkSettings, ['networkMode' => 'multi', 'networkKillSwitch' => true]);
    $wholeMultiUp = new Plugin();
    $network->invoke(null, $wholeMultiUp, $wholeMulti, $interfaces, $profiles, $liveHealth, $wan, true);
    $wholeMultiDown = clone $wholeMultiUp;
    $compileSmart->invoke(null, $wholeMultiDown, $wholeMulti, $interfaces, $services, $profiles,
        ['jp' => ['reachable' => false]]);
    $networkKill = $wholeMultiDown->rules[Policy::marker('kill', 'network:lan')];
    checkRouting($networkKill['interface'] === 'lan' && $networkKill['from'] === 'any' && $networkKill['to_not'] &&
        $networkKill['priority'] > $block['priority'] &&
        !isset($wholeMultiDown->rules[$networkOutage], $wholeMultiDown->rules[Policy::marker('service', 'streaming:lan')]) &&
        isset($wholeMultiDown->rules[Policy::marker('kill_v6', 'network:lan')],
            $wholeMultiDown->rules[Policy::marker('service_guard', 'streaming:lan')]),
        'Protected Multi-Path denies unmatched traffic and guards the failed service without a segment-wide early outage.');
    $compileSmart->invoke(null, $wholeMultiUp, $wholeMulti, $interfaces, $services, $profiles, []);
    $wholeMultiUnchecked = new Plugin();
    $network->invoke(null, $wholeMultiUnchecked, array_replace($wholeMulti, ['networkKillSwitch' => false]),
        $interfaces, $profiles, [], $wan);
    checkRouting($wholeMultiUnchecked->rules === [] && !isset($wholeMultiUp->rules[$networkOutage]) &&
        !isset($wholeMultiUp->rules[$smartScope]) &&
        $wholeMultiUp->rules[$combinedScope]['to'] === '<' . Policy::COMBINED_LOCAL_TABLE . '>' &&
        $wholeMultiUp->rules[Policy::marker('service', 'streaming:lan')]['gateway'] === 'VPN' &&
        $wholeMultiUp->rules[Policy::marker('kill', 'network:lan')]['priority'] > $pass['priority'] &&
        array_column($wholeMultiUp->dns, 'local-port') === array_fill(0, 2, (string)Resolver::PROTECTED_MULTI_PORT),
        'A protected Multi-Path scope can use valid pinned services before probes while routing DNS without a native fallback.');
    $multiNetwork = Policy::routingSettings(array_replace($networkSettings, [
        'networkMode' => 'multi', 'interfaces' => ['lan', 'opt2'], 'tailscaleInterfaces' => ['opt2'],
        'strictInterfaces' => ['lan'], 'smartAssignedOnly' => true
    ]));
    checkRouting($multiNetwork['smartInterfaces'] === ['lan'] && $multiNetwork['strictInterfaces'] === [] &&
        !$multiNetwork['smartAssignedOnly'], 'Multi-Path under Whole-Network coverage uses selected LANs without per-IP assignment.');

    $chicago = array_replace($profiles['jp'], [
        'id' => 'us', 'kind' => 'native', 'interface' => 'ovpnc1', 'logicalInterface' => 'opt2',
        'gateway' => 'NORD', 'address' => '198.51.100.20', 'dnsPort' => 46652
    ]);
    $combinedProfiles = $profiles + ['us' => $chicago];
    $combinedNetwork = Policy::routingSettings(array_replace($networkSettings, [
        'networkMode' => 'full_multi', 'networkProfile' => 'us', 'networkKillSwitch' => false
    ]));
    $basePass = Policy::marker('device', 'network:lan');
    $baseKill = Policy::marker('kill', 'network:lan');
    $baseKillV6 = Policy::marker('kill_v6', 'network:lan');
    $baseDnsKill = Policy::marker('kill_dns', 'network:lan');
    $netflixPass = Policy::marker('service', 'streaming:lan');
    $netflixKill = Policy::marker('service_guard', 'streaming:lan');
    $compileCombined = function (array $health = [], array $wanRoutes = [], bool $kill = false,
        ?array $overrides = null) use (
        $network, $compileSmart, $combinedNetwork, $interfaces, $combinedProfiles, $services,
        $compileBypass, $bypassList
    ): Plugin {
        $plan = new Plugin();
        $settings = array_replace($combinedNetwork, ['networkKillSwitch' => $kill]);
        $network->invoke(null, $plan, $settings, $interfaces, $combinedProfiles, $health, $wanRoutes, !$kill);
        $compileSmart->invoke(null, $plan, $settings, $interfaces, $overrides ?? $services, $combinedProfiles, $health);
        $compileBypass->invoke(null, $plan, $settings, $interfaces, $bypassList, [], $wanRoutes, [], new Diagnostics());
        return $plan;
    };
    $combined = $compileCombined([], $wan);
    checkRouting(SmartRouting::activeServices($combinedNetwork, $bypassList + $services) === $services + $bypassList &&
        $combined->rules[$directMarker]['priority'] < $combined->rules[$netflixPass]['priority'] &&
        $combined->rules[$netflixPass]['gateway'] === 'VPN' && $combined->rules[$basePass]['gateway'] === 'NORD' &&
        $combined->rules[$netflixPass]['priority'] < $combined->rules[$netflixKill]['priority'] &&
        $combined->rules[$netflixKill]['priority'] < $combined->rules[$basePass]['priority'] &&
        $combined->rules[$basePass]['priority'] < $combined->rules[$baseKill]['priority'] &&
        $combined->rules[$baseKill]['quick'] && $combined->rules[$baseKillV6]['quick'] &&
        $combined->rules[$basePass]['to'] === '<' . Policy::COMBINED_LOCAL_TABLE . '>' &&
        $combined->rules[$combinedScope]['to'] === $combined->rules[$basePass]['to'] &&
        !isset($combined->rules[$smartScope]) && count($combined->dns) === 2 &&
        array_column($combined->dns, 'local-port') === array_fill(0, 2, (string)Resolver::combinedPort($chicago)),
        'Combined coverage uses Bypass, then VPN service routes, then the default tunnel, with DNS classification on both families.');
    $overrideDown = $compileCombined(['jp' => ['reachable' => false]]);
    checkRouting(!isset($overrideDown->rules[$netflixPass]) &&
        $overrideDown->rules[$netflixKill]['priority'] < $overrideDown->rules[$basePass]['priority'],
        'A failed service guard takes precedence over a healthy default VPN.');
    $baseDown = $compileCombined(['us' => ['reachable' => false]], $wan, true);
    checkRouting(!isset($baseDown->rules[$basePass]) && isset($baseDown->rules[$netflixPass], $baseDown->rules[$baseKill]) &&
        !isset($baseDown->rules[$fallbackMarker], $baseDown->rules[$directMarker]) &&
        !isset($baseDown->rules[$networkOutage]) &&
        $baseDown->rules[$netflixKill]['priority'] < $baseDown->rules[$baseKill]['priority'] &&
        array_column($baseDown->dns, 'local-port') === array_fill(0, 2, (string)Resolver::protectedCombinedPort($chicago)),
        'A protected base outage blocks unmatched traffic and keeps healthy overrides and their DNS available.');
    $protectedCombined = $compileCombined([], $wan, true);
    checkRouting(!isset($protectedCombined->rules[$directMarker], $protectedCombined->rules[$networkOutage]) &&
        isset($protectedCombined->rules[$basePass], $protectedCombined->rules[$netflixPass]) &&
        $protectedCombined->dns[0]['local-port'] === (string)Resolver::protectedCombinedPort($chicago),
        'Healthy protected combined routing uses both chosen tunnels and never enables ISP Bypass.');
    $anotherService = array_replace($staticService, ['id' => 'other', 'profile' => 'us']);
    $protectedServiceDown = $compileCombined(['jp' => ['reachable' => false]], $wan, true,
        $services + $mixedServices + ['other' => $anotherService]);
    $otherPass = Policy::marker('service', 'other:lan');
    $mixedGuard = Policy::marker('service_guard', 'mixed:lan');
    $mixedDnsGuard = Policy::marker('service_dns_guard', 'mixed:lan');
    checkRouting(!isset($protectedServiceDown->rules[$netflixPass], $protectedServiceDown->rules[$directMarker],
        $protectedServiceDown->rules[$networkOutage], $protectedServiceDown->rules[$networkOutage6]) &&
        $protectedServiceDown->rules[$basePass]['gateway'] === 'NORD' &&
        $protectedServiceDown->rules[$otherPass]['gateway'] === 'NORD' &&
        $protectedServiceDown->rules[$netflixKill]['priority'] < $protectedServiceDown->rules[$basePass]['priority'] &&
        $protectedServiceDown->rules[$mixedGuard]['priority'] < $protectedServiceDown->rules[$basePass]['priority'] &&
        $protectedServiceDown->rules[$mixedDnsGuard]['priority'] < $protectedServiceDown->rules[$basePass]['priority'],
        'Failed static and learned overrides stay blocked while a healthy protected base and other overrides continue.');
    $noHealth = $compileCombined(['jp' => ['reachable' => true, 'checkedAt' => time() - 3600]], $wan, true);
    $noOverrides = $compileCombined([], $wan, true, []);
    checkRouting(isset($noHealth->rules[$basePass], $noHealth->rules[$netflixPass], $noOverrides->rules[$basePass]) &&
        !isset($noHealth->rules[$networkOutage], $noOverrides->rules[$networkOutage], $noOverrides->rules[$fallbackMarker]),
        'A stale successful check or empty service list cannot suppress the protected base tunnel.');
    $combinedFallback = $compileCombined(['us' => ['reachable' => false]], $wan);
    checkRouting($combinedFallback->rules[$netflixKill]['priority'] < $combinedFallback->rules[$fallbackMarker]['priority'] &&
        $combinedFallback->rules[$fallbackMarker]['priority'] < $combinedFallback->rules[$baseKill]['priority'] &&
        $combinedFallback->rules[$fallbackMarker]['gateway'] === 'WAN_DHCP' &&
        array_column($combinedFallback->dns, 'local-port') === array_fill(0, 2, (string)Resolver::COMBINED_FALLBACK_PORT),
        'Combined WAN fallback uses native DNS while preserving the explicit route and guard for each override.');
    \OPNsense\Core\Config::$fixture = new SimpleXMLElement('<opnsense><system><enablenatreflectionhelper>1</enablenatreflectionhelper></system></opnsense>');
    $disabledDns = $compileCombined();
    checkRouting($disabledDns->dns === [] &&
        $disabledDns->rules[$baseDnsKill]['to_port'] === '53' &&
        $disabledDns->rules[$baseDnsKill]['priority'] < $disabledDns->rules[$basePass]['priority'],
        'If native reflection prevents DNS redirection, reject raw DNS before the base route.');
    \OPNsense\Core\Config::$fixture = null;

    $assignment = ['interface' => 'lan', 'ip' => '192.0.2.23', 'mac' => '02:00:00:00:00:23',
        'profile' => 'jp', 'backup' => '', 'failure' => 'block'];
    $compileDevice = new ReflectionMethod(Firewall::class, 'registerAssignments');
    $diag = new Diagnostics();
    $protectedLan = ['device-a' => $assignment + ['mode' => 'full', 'ipv6' => '2001:db8::23']];
    $sharedLan = new ReflectionMethod(Firewall::class, 'registerSharedLanGuards');
    $deviceCoverage = array_replace($settings, ['coverage' => 'device']);
    $privacyGuard = new Plugin();
    $sharedLan->invoke(null, $privacyGuard, $interfaces, $deviceCoverage, $protectedLan, $diag);
    $v6 = $privacyGuard->rules[Policy::marker('kill_interface_v6', 'lan')];
    checkRouting($v6['from'] === 'any' && $v6['ipprotocol'] === 'inet6' && $v6['to_not'] &&
        !isset($privacyGuard->rules[Policy::marker('kill_unbound_v4', 'lan')]) &&
        $privacyGuard->dns[0]['priority'] < 64 && $privacyGuard->dns[0]['local-port'] === (string)Resolver::LOCAL_PORT,
        'A protected LAN rule covers unknown IPv6 sources and intercepts DNS before shared Multi-Path DNS.');
    $unbound = new Plugin();
    $diag->reserved = false;
    $sharedLan->invoke(null, $unbound, $interfaces, $deviceCoverage, $protectedLan, $diag);
    $diag->reserved = true;
    checkRouting(($unbound->rules[Policy::marker('kill_unbound_v4', 'lan')]['from'] ?? '') === 'any' &&
        array_column($unbound->dns, 'priority') === [53, 53],
        'An unconfirmed IPv4 identity closes upstream access and DNS for that interface.');
    $uplink = new Plugin();
    (new ReflectionMethod(Firewall::class, 'registerUplinkGuards'))->invoke(null, $uplink, [
        'wan' => ['if' => 'igc0'], 'opt2' => ['if' => 'igc2', 'gatewayv6' => 'ISP6'],
        'opt3' => ['if' => 'wg0', 'gateway' => 'VPN'], 'lan' => ['if' => 'igc1']
    ]);
    checkRouting(array_keys($uplink->rules) === [Policy::marker('tunnel_only', 'wan'), Policy::marker('tunnel_only', 'opt2')] &&
        $uplink->rules[Policy::marker('tunnel_only', 'wan')]['ipprotocol'] === 'inet46' &&
        $uplink->rules[Policy::marker('tunnel_only', 'opt2')]['tagged'] === 'blankvpn_tunnel_only',
        'Tagged tunnel traffic is blocked outbound on primary and additional ISP gateways.');
    $deviceScopes = Firewall::bypassScopes($settings + ['coverage' => 'device'], [
        'protected' => $assignment + ['mode' => 'full', 'ipv6' => '2001:db8::23'],
        'blocked' => array_replace($assignment, ['mode' => 'blocked', 'ip' => '192.0.2.24']),
        'off' => array_replace($assignment, ['mode' => 'disabled', 'ip' => '192.0.2.25']),
        'unassigned' => array_replace($assignment, ['mode' => 'default', 'ip' => '192.0.2.26']),
        'unprotected' => array_replace($assignment, ['mode' => 'full', 'ip' => '192.0.2.27', 'killSwitch' => '0']),
        'unmanaged' => array_replace($assignment, ['mode' => 'full', 'interface' => 'opt2'])
    ], $diag);
    checkRouting($deviceScopes === ['lan' => [
        'inet' => ['all' => true, 'sources' => ['192.0.2.23', '192.0.2.27'],
            'excluded' => ['192.0.2.23', '192.0.2.24', '192.0.2.25', '192.0.2.27']],
        'inet6' => ['all' => true, 'sources' => ['2001:db8::23'], 'excluded' => ['2001:db8::23']]
    ]] && Firewall::bypassScopes(array_replace($networkSettings, ['networkMode' => 'blocked']), [], $diag) === [],
        'Explicit Bypass includes protected devices but excludes Blocked and Off devices.');
    $torrentScopes = Firewall::bypassScopes($settings + ['coverage' => 'device'], [
        'nas' => $assignment + ['mode' => 'full', 'torrentMode' => '1']
    ], $diag);
    checkRouting(Policy::killSwitch($assignment + ['mode' => 'full', 'killSwitch' => '0', 'torrentMode' => '1']) &&
        !in_array('192.0.2.23', $torrentScopes['lan']['inet']['sources'] ?? [], true) &&
        in_array('192.0.2.23', $torrentScopes['lan']['inet']['excluded'] ?? [], true),
        'Torrent Mode enforces Kill Switch and removes the device from every Bypass source.');
    $combinedDeviceSettings = $settings + ['smartAssignedOnly' => true];
    $combinedDevice = new Plugin();
    $combinedAssignments = [
        'device-a' => array_replace($assignment, [
            'mode' => 'full_multi', 'ipv6' => '2001:db8::23', 'profile' => 'us',
            'failure' => 'block', 'killSwitch' => '1'
        ]),
        'device-b' => array_replace($assignment, [
            'mode' => 'multi', 'ip' => '192.0.2.24', 'profile' => ''
        ]),
    ];
    $compileDevice->invoke(null, $combinedDevice, $combinedDeviceSettings, $interfaces, $combinedAssignments,
        $combinedProfiles, [], $diag);
    $compileSmart->invoke(null, $combinedDevice, $combinedDeviceSettings, $interfaces, $services,
        $combinedProfiles, [], $combinedAssignments, $diag);
    $scope = $combinedDevice->rules[$combinedScope];
    $ordinary = $combinedDevice->rules[$smartScope];
    checkRouting($GLOBALS['policyFiles'][trim($scope['from'], '<>')] === "192.0.2.23\n2001:db8::23\n" &&
        $GLOBALS['policyFiles'][trim($ordinary['from'], '<>')] === "192.0.2.24\n" &&
        $scope['tag'] === $ordinary['tag'] && $scope['to'] !== $ordinary['to'] &&
        $combinedDevice->rules[Policy::marker('device', 'device-a')]['from'] === '192.0.2.23' &&
        $combinedDevice->rules[Policy::marker('kill_v6', 'device-a')]['from'] === '2001:db8::23' &&
        array_column($combinedDevice->dns, 'local-port') === [
            (string)Resolver::protectedCombinedPort($chicago), (string)Resolver::protectedCombinedPort($chicago),
            (string)SmartRouting::PORT
        ], 'Device overrides carry their own local scope and DNS default while ordinary Multi-Path devices keep theirs.');
    $combinedOff = ['device-a' => array_replace($combinedAssignments['device-a'], [
        'killSwitch' => '0', 'failure' => 'wan'
    ])];
    $offUp = new Plugin();
    $compileDevice->invoke(null, $offUp, $combinedDeviceSettings, $interfaces, $combinedOff,
        $combinedProfiles, [], $diag, false, $wan);
    checkRouting(!Policy::killSwitch($combinedOff['device-a']) &&
        isset($offUp->rules[Policy::marker('device', 'device-a')]) &&
        !isset($offUp->rules[Policy::marker('wan_fallback', 'device-a:inet')]) &&
        array_column($offUp->dns, 'local-port') === array_fill(0, 2, (string)Resolver::combinedPort($chicago)),
        'An unchecked combined device uses its base server while the tunnel is healthy.');
    $offDown = new Plugin();
    $compileDevice->invoke(null, $offDown, $combinedDeviceSettings, $interfaces, $combinedOff,
        $combinedProfiles, ['us' => ['reachable' => false]], $diag, false, $wan);
    $compileSmart->invoke(null, $offDown, $combinedDeviceSettings, $interfaces, $services,
        $combinedProfiles, [], $combinedOff, $diag);
    $deviceFallback = Policy::marker('wan_fallback', 'device-a:inet');
    checkRouting(!isset($offDown->rules[Policy::marker('device', 'device-a')]) &&
        $offDown->rules[$deviceFallback]['gateway'] === 'WAN_DHCP' &&
        $offDown->rules[$netflixPass]['priority'] < $offDown->rules[$deviceFallback]['priority'] &&
        $offDown->rules[$deviceFallback]['priority'] < $offDown->rules[Policy::marker('kill', 'device-a')]['priority'] &&
        array_column($offDown->dns, 'local-port') === array_fill(0, 2, (string)Resolver::COMBINED_FALLBACK_PORT) &&
        Resolver::usesWanFallback($combinedDeviceSettings, $combinedOff) &&
        Policy::combinedProfiles($combinedDeviceSettings, $combinedAssignments + [
            'device-c' => array_replace($combinedOff['device-a'], ['ip' => '192.0.2.25'])
        ])['us'] === [true, false],
        'An unchecked combined device falls back only for default traffic; healthy overrides still precede WAN.');
    $offOverrideDown = new Plugin();
    $compileDevice->invoke(null, $offOverrideDown, $combinedDeviceSettings, $interfaces, $combinedOff,
        $combinedProfiles, ['us' => ['reachable' => false]], $diag, false, $wan);
    $compileSmart->invoke(null, $offOverrideDown, $combinedDeviceSettings, $interfaces, $services,
        $combinedProfiles, ['jp' => ['reachable' => false]], $combinedOff, $diag);
    checkRouting(!isset($offOverrideDown->rules[$netflixPass]) &&
        $offOverrideDown->rules[$netflixKill]['priority'] < $offOverrideDown->rules[$deviceFallback]['priority'],
        'A failed Multi-Path override remains blocked even when the unchecked base falls back to WAN.');
    $good = new Plugin();
    $compileDevice->invoke(null, $good, $settings, $interfaces, ['device-a' => $assignment], $profiles, [], $diag);
    $device = $good->rules[Policy::marker('device', 'device-a')];
    $deviceStun = $good->rules[Policy::marker('stun', 'device-a:19302:19309')];
    checkRouting($deviceStun['type'] === 'pass' && $deviceStun['gateway'] === 'VPN' &&
        $deviceStun['from'] === $assignment['ip'] && $deviceStun['priority'] < $device['priority'],
        'An individual full-route device keeps STUN on its selected tunnel.');
    $kill = $good->rules[Policy::marker('kill', 'device-a')];
    checkRouting($device['from'] === '192.0.2.23' && $kill['from'] === $device['from'], 'A shared-LAN guard applies to only the assigned IPv4.');
    checkRouting($device['priority'] < $kill['priority'] && $kill['to_not'], 'Protect the assigned address without blocking approved local destinations.');
    checkRouting($device['tag'] === 'blankvpn_tunnel_only', 'Every protected tunnel state carries the WAN egress tag.');
    $ipv6FailOpen = new Plugin();
    $compileDevice->invoke(null, $ipv6FailOpen, $settings, $interfaces, ['device-a' => array_replace($assignment, [
        'failure' => 'wan', 'killSwitch' => '0', 'ipv6' => '2001:db8::23'
    ])], $profiles, [], $diag);
    checkRouting(($ipv6FailOpen->rules[Policy::marker('kill_v6', 'device-a')]['from'] ?? '') === '2001:db8::23' &&
        ($ipv6FailOpen->rules[Policy::marker('kill_v6', 'device-a')]['ipprotocol'] ?? '') === 'inet6',
        'Per-device WAN fail-open must not leak IPv6 outside its IPv4-only VPN route.');
    $down = new Plugin();
    $compileDevice->invoke(null, $down, $settings, $interfaces, ['device-a' => $assignment], $profiles, ['jp' => ['reachable' => false]], $diag);
    checkRouting(isset($down->rules[Policy::marker('kill', 'device-a')]) &&
        $down->rules[Policy::marker('stun', 'device-a:19302:19309')]['type'] === 'block' &&
        !isset($down->rules[Policy::marker('device', 'device-a')]), 'Down exit must remove the pass and preserve the IPv4 guard.');
    $legacyConflict = new Plugin();
    $conflictingRule = array_replace($assignment, ['failure' => 'wan', 'killSwitch' => '1', 'ipv6' => '2001:db8::23']);
    $compileDevice->invoke(null, $legacyConflict, $settings, $interfaces, ['device-a' => $conflictingRule],
        $profiles, ['jp' => ['reachable' => false]], $diag, true);
    checkRouting(isset($legacyConflict->rules[Policy::marker('kill_outage', 'device-a:inet')],
        $legacyConflict->rules[Policy::marker('kill_outage', 'device-a:inet6')]) &&
        !isset($legacyConflict->rules[Policy::marker('device', 'device-a')]) &&
        array_column($legacyConflict->dns, 'local-port') === array_fill(0, 2, (string)Resolver::LOCAL_PORT),
        'An explicit checked per-device switch overrides old or imported WAN fallback settings.');
    \OPNsense\Core\Config::$fixture = new SimpleXMLElement('<opnsense/>');
    $native = \OPNsense\Core\Config::$fixture->addChild('OPNsense')->addChild('tailscale')->addChild('settings');
    $native->addChild('enabled', '1');
    $native->addChild('advertiseExitNode', '1');
    $native->addChild('disableSNAT', '1');
    $tailnet = array_replace($assignment, [
        'kind' => 'tailnet', 'interface' => Policy::TAILSCALE_DEVICE, 'ip' => '100.101.102.103',
        'ipv6' => 'fd7a:115c:a1e0::103', 'mac' => ''
    ]);
    checkRouting(!Policy::assignmentPaused($tailnet) && Policy::assignmentPaused($tailnet + ['paused' => '1']) &&
        !Policy::assignmentPaused($assignment + ['paused' => '1']), 'Saved LAN and legacy Tailscale rules stay enabled.');
    $tailnetSettings = array_replace($settings, ['interfaces' => [Policy::TAILSCALE_DEVICE], 'tailscaleInterfaces' => []]);
    $tailnetInterfaces = [Policy::TAILSCALE_DEVICE => ['if' => Policy::TAILSCALE_DEVICE]];
    $nativePeer = new Plugin();
    $compileDevice->invoke(null, $nativePeer, $tailnetSettings, $tailnetInterfaces,
        ['native-peer' => $tailnet], $profiles, [], $diag);
    $tailnetPass = $nativePeer->rules[Policy::marker('device', 'native-peer')];
    checkRouting($tailnetPass['interface'] === Policy::TAILSCALE_DEVICE && $tailnetPass['from'] === $tailnet['ip'] &&
        $tailnetPass['gateway'] === 'VPN' && $tailnetPass['state-policy'] === 'if-bound' &&
        $tailnetPass['tag'] === 'blankvpn_tailnet_tunnel' && $tailnetPass['scrub'] === 'max-mss 1240' &&
        $nativePeer->nat[0]['from'] === $tailnet['ip'] &&
        $nativePeer->rules[Policy::marker('kill_v6', 'native-peer')]['from'] === $tailnet['ipv6'],
        'A native peer routes through its VPN and blocks IPv6 with a kill switch.');
    $pausedPeer = new Plugin();
    $compileDevice->invoke(null, $pausedPeer, $tailnetSettings, $tailnetInterfaces,
        ['native-peer' => $tailnet + ['paused' => '1']], $profiles, [], $diag);
    checkRouting($pausedPeer->rules === [] && $pausedPeer->nat === [] && $pausedPeer->dns === [],
        'A paused Tailscale rule must produce no route, DNS redirect, or kill switch.');
    $saved = array_replace($combinedNetwork, [
        'enabled' => true, 'interfaces' => ['lan', 'opt2'], 'tailscaleInterfaces' => ['opt2'],
        'tailnetEnabled' => true, 'tailnetCoverage' => 'device', 'tailnetNetworkMode' => 'disabled',
        'tailnetNetworkProfile' => '', 'tailnetNetworkKillSwitch' => true
    ]);
    $localScope = Policy::scope($saved, 'local', ['native-peer' => $tailnet]);
    $peerScope = Policy::scope($saved, 'tailscale', ['native-peer' => $tailnet]);
    checkRouting($localScope['coverage'] === 'network' && $localScope['interfaces'] === ['lan'] &&
        $peerScope['coverage'] === 'device' && $peerScope['interfaces'] === ['opt2', Policy::TAILSCALE_DEVICE] &&
        Policy::deviceAssignments(['scopes' => [$localScope, $peerScope]], [
            'native-peer' => $tailnet, 'lan' => $assignment
        ]) === ['native-peer' => $tailnet],
        'Local whole-network routing and individual Tailscale peer routing are independent.');
    checkRouting(Policy::scope($saved, 'tailscale')['interfaces'] === ['opt2', Policy::TAILSCALE_DEVICE],
        'Native exit traffic must have an ingress even with no saved peer rules.');
    $sharedMultiRows = [
        'iphone' => array_replace($assignment, ['mode' => 'multi', 'profile' => '', 'killSwitch' => '0']),
        'ipad' => array_replace($assignment, [
            'mode' => 'multi', 'profile' => '', 'killSwitch' => '0', 'ip' => '192.0.2.24'
        ]),
        'mac' => array_replace($assignment, ['mode' => 'default', 'ip' => '192.0.2.25']),
        'remote-phone' => array_replace($tailnet, ['mode' => 'multi', 'profile' => '', 'killSwitch' => '0'])
    ];
    $sharedMultiSettings = array_replace($saved, [
        'coverage' => 'device', 'networkMode' => 'disabled', 'smartInterfaces' => [],
        'tailnetCoverage' => 'device', 'tailnetNetworkMode' => 'disabled'
    ]);
    $localMultiScope = Policy::scope($sharedMultiSettings, 'local', $sharedMultiRows);
    $tailnetMultiScope = Policy::scope($sharedMultiSettings, 'tailscale', $sharedMultiRows);
    $defaultMultiScope = Policy::scope(array_replace($sharedMultiSettings, [
        'defaultMode' => 'multi', 'defaultProfile' => '', 'defaultKillSwitch' => false
    ]), 'local', $sharedMultiRows);
    checkRouting(in_array('lan', $defaultMultiScope['smartInterfaces'], true) &&
        $defaultMultiScope['defaultMultiInterfaces'] === ['lan'] &&
        Policy::inheritsDefault($defaultMultiScope, $sharedMultiRows['mac']) &&
        !Policy::inheritsDefault($defaultMultiScope, $sharedMultiRows['iphone']),
        'A default Multi-Path connection activates classification on managed Local interfaces only.');
    $namedOnlyPlan = new Plugin();
    (new ReflectionMethod(Firewall::class, 'registerAssignments'))->invoke(null, $namedOnlyPlan,
        $defaultMultiScope, $interfaces, ['mac' => $sharedMultiRows['mac']], $profiles, [], $diag);
    checkRouting($namedOnlyPlan->rules === [] && $namedOnlyPlan->dns === [],
        'A name-only device record must not override its Default Connection or DNS.');
    $multiInterfaces = $interfaces + $tailnetInterfaces;
    $defaultMultiPlan = new Plugin();
    $compileSmart->invoke(null, $defaultMultiPlan, $defaultMultiScope, $multiInterfaces,
        SmartRouting::forwardServices($defaultMultiScope, $services), $profiles, [],
        Policy::scopedAssignments($defaultMultiScope, $sharedMultiRows), $diag);
    checkRouting(!isset($defaultMultiPlan->rules[Policy::marker('smart_scope', 'lan')]['from']),
        'Default Multi-Path must classify named devices without individual routes.');
    $defaultCombinedScope = Policy::scope(array_replace($sharedMultiSettings, [
        'defaultMode' => 'full_multi', 'defaultProfile' => 'jp',
        'defaultBackupProfile' => '', 'defaultKillSwitch' => true
    ]), 'local', $sharedMultiRows);
    checkRouting(isset(Policy::combinedProfiles($defaultCombinedScope, $sharedMultiRows)['jp']),
        'A default base with Multi-Path prepares its protected DNS listener.');
    $localMultiPlan = new Plugin();
    $tailnetMultiPlan = new Plugin();
    $compileSmart->invoke(null, $localMultiPlan, $localMultiScope, $multiInterfaces,
        SmartRouting::forwardServices($localMultiScope, $services), $profiles, [],
        Policy::scopedAssignments($localMultiScope, $sharedMultiRows), $diag);
    $compileSmart->invoke(null, $tailnetMultiPlan, $tailnetMultiScope, $multiInterfaces,
        SmartRouting::forwardServices($tailnetMultiScope, $services), $profiles, [],
        Policy::scopedAssignments($tailnetMultiScope, $sharedMultiRows), $diag);
    $localSource = $localMultiPlan->rules[Policy::marker('smart_scope', 'lan')]['from'];
    $tailnetSource = $tailnetMultiPlan->rules[Policy::marker('smart_scope', Policy::TAILSCALE_DEVICE)]['from'];
    checkRouting($GLOBALS['policyFiles'][trim($localSource, '<>')] === "192.0.2.23\n192.0.2.24\n" &&
        $GLOBALS['policyFiles'][trim($tailnetSource, '<>')] === "100.101.102.103\nfd7a:115c:a1e0::103\n" &&
        $localMultiPlan->rules[Policy::marker('service', 'streaming:lan')]['gateway'] === 'VPN' &&
        $tailnetMultiPlan->rules[Policy::marker('service', 'streaming:' . Policy::TAILSCALE_DEVICE)]['gateway'] === 'VPN' &&
        $localMultiPlan->nat[0]['from'] === 'lan' &&
        $tailnetMultiPlan->nat[0]['from'] === Policy::TAILSCALE_V4 &&
        count($localMultiPlan->dns) === 2 && count($tailnetMultiPlan->dns) === 2,
        'The same Multi-Path list serves every assigned Local and Tailscale device without including unassigned devices.');
    $videoId = \OPNsense\BlankVpn\YouTubeRules::ID;
    $sharedVideo = ['id' => $videoId, 'managed' => true, 'profile' => 'jp', 'include' => ['www.google.com'],
        'domains' => ['youtube.com', 'www.google.com', '203.0.113.0/24'], 'exclude' => []];
    $compileVideo = static function (array $settings, array $rows = [], array $changes = [], array $health = [],
        bool $bypass = true) use ($sharedVideo, $videoId, $mixedBypass, $compileSmart, $compileBypass,
            $compileDevice, $multiInterfaces, $combinedProfiles, $diag, $wan): array {
        $plan = new Plugin();
        $forward = SmartRouting::forwardServices($settings, [$videoId => $changes + $sharedVideo]);
        if ($bypass) {
            $compileBypass->invoke(null, $plan, $settings, $multiInterfaces, $mixedBypass, $forward, $wan, $rows, $diag);
        }
        if ($rows !== []) {
            $compileDevice->invoke(null, $plan, $settings, $multiInterfaces, $rows, $combinedProfiles, $health, $diag, $bypass, $wan);
        }
        $compileSmart->invoke(null, $plan, $settings, $multiInterfaces, $forward, $combinedProfiles, $health, $rows, $diag, $bypass);
        return $plan->rules;
    };
    $videoRules = $compileVideo($wholeMulti);
    $videoPass = Policy::marker('service_dns', $videoId . ':lan');
    $videoGuard = Policy::marker('service_dns_guard', $videoId . ':lan');
    $videoCombined = Policy::marker('youtube_combined', 'lan:inet');
    foreach (['inet', 'inet6'] as $family) {
        $key = 'lan:' . $family;
        $sourceRule = $videoRules[Policy::marker('bypass_default', $key)];
        $sharedRule = $videoRules[Policy::marker('youtube_combined', $key)];
        $restoreRule = $videoRules[Policy::marker('bypass_static', $key)];
        $wanRule = $videoRules[Policy::marker('bypass', $key . ':learned')];
        checkRouting($sourceRule['priority'] < $sharedRule['priority'] &&
            $sharedRule['priority'] < $restoreRule['priority'] && $restoreRule['priority'] < $wanRule['priority'] &&
            $sharedRule['type'] === 'match' && !$sharedRule['quick'] && $sharedRule['tagged'] === $sourceRule['tag'] &&
            $sharedRule['tag'] !== $wanRule['tagged'] && $sharedRule['to'] === '<' . SmartRouting::table($sharedVideo) . '>' &&
            $restoreRule['type'] === 'match' && !$restoreRule['quick'] && $restoreRule['tagged'] === $sharedRule['tag'] &&
            $restoreRule['tag'] === $wanRule['tagged'] &&
            $restoreRule['to'] === $videoRules[Policy::marker('bypass', $key . ':static')]['to'],
            'Only learned YouTube addresses skip learned WAN Bypass. Explicit static Bypass keeps its original tag.');
    }
    $videoDown = $compileVideo($wholeMulti, health: ['jp' => ['reachable' => false]]);
    checkRouting($videoRules[$combinedScope]['priority'] > $videoRules[$directGuard]['priority'] &&
        $videoRules[$videoPass]['tagged'] === $videoRules[$combinedScope]['tag'] &&
        $videoRules[$videoPass]['gateway'] === 'VPN' && !isset($videoDown[$videoPass]) &&
        $videoDown[$videoCombined] === $videoRules[$videoCombined] &&
        $videoDown[$videoGuard]['tagged'] === $videoDown[$combinedScope]['tag'] &&
        $videoDown[$videoGuard]['to'] === $videoDown[$videoCombined]['to'] &&
        $videoDown[$videoGuard]['type'] === 'block' && $videoDown[$videoGuard]['quick'],
        'Shared addresses follow normal Multi-Path policy and remain guarded when the YouTube tunnel fails.');
    $baseOnly = ['base-only' => array_replace($assignment, ['mode' => 'full', 'ip' => '192.0.2.29'])];
    $videoDevices = $compileVideo($combinedDeviceSettings + ['coverage' => 'device'], $combinedAssignments + $baseOnly);
    foreach (['youtube_smart' => $smartScope, 'youtube_combined' => $combinedScope] as $kind => $key) {
        $match = $videoDevices[Policy::marker($kind, 'lan:inet')];
        checkRouting($match['from'] === $videoDevices[$key]['from'] && !$match['from_not'] &&
            !str_contains($GLOBALS['policyFiles'][trim($match['from'], '<>')], '192.0.2.29'),
            'Base-only devices must not inherit the YouTube exception of another device.');
    }
    $videoStun = $videoDevices[Policy::marker('stun', 'device-a:19302:19309')];
    $videoDnsGuard = $videoDevices[Policy::marker('kill_dns', 'device-a')];
    checkRouting($videoStun['quick'] && !isset($videoStun['tagged']) && $videoStun['gateway'] === 'NORD' &&
        $videoDnsGuard['quick'] && !isset($videoDnsGuard['tagged']) && $videoDnsGuard['type'] === 'block' &&
        $videoDnsGuard['priority'] < $videoDevices[$directMarker]['priority'],
        'The selected base STUN route and protected DNS guard must work independently of shared address tags.');
    $videoDefault = $compileVideo($defaultMultiScope, $baseOnly);
    $defaultMatch = $videoDefault[Policy::marker('youtube_smart', 'lan:inet')];
    checkRouting($defaultMatch['from_not'] && $defaultMatch['from'] === $videoDefault[$smartScope]['from'] &&
        str_contains($GLOBALS['policyFiles'][trim($defaultMatch['from'], '<>')], '192.0.2.29'),
        'Default Multi-Path must honor source exclusions for explicit base-only routes.');
    $videoTailnet = $compileVideo($tailnetMultiScope, Policy::scopedAssignments($tailnetMultiScope, $sharedMultiRows));
    checkRouting($videoTailnet[Policy::marker('youtube_smart', Policy::TAILSCALE_DEVICE . ':inet')]['from'] === $tailnetSource,
        'Tailscale learned YouTube precedence must be confined to the selected peers.');
    foreach ([['managed' => false], ['include' => []], ['domains' => ['youtube.com']], ['profile' => '']] as $change) {
        $ordinaryRules = $compileVideo($wholeMulti, changes: $change);
        checkRouting(!isset($ordinaryRules[$videoCombined]) &&
            $ordinaryRules[Policy::marker('bypass_default', 'lan:inet')]['priority'] === Policy::PRIORITY + 7,
            'Only an active managed YouTube list explicitly including www.google.com changes Bypass priority.');
    }
    checkRouting(!isset($compileVideo($wholeMulti, bypass: false)[$videoCombined]),
        'YouTube alone needs no Bypass tag changes.');
    $direct = new Plugin();
    $directId = 'network:tailscale0';
    (new ReflectionMethod(Firewall::class, 'registerTailnetInternet'))->invoke(null, $direct, $directId,
        Policy::TAILSCALE_DEVICE, ['inet' => Policy::TAILSCALE_V4, 'inet6' => Policy::TAILSCALE_V6], $wan);
    $directPass = $direct->rules[Policy::marker('tailnet_internet', $directId . ':inet')];
    checkRouting($directPass['state-policy'] === 'if-bound' && $directPass['quick'] === false &&
        $directPass['priority'] > $tailnetPass['priority'] &&
        $directPass['to'] === '<' . Policy::COMBINED_LOCAL_TABLE . '>' && $directPass['to_not'] &&
        $direct->nat[0]['from'] === Policy::TAILSCALE_V4 && $direct->nat[0]['interface'] === 'wan',
        'Ordinary exit-node Internet runs after device and firewall rules with its own WAN NAT.');
    $disabledScope = new Plugin();
    (new ReflectionMethod(Firewall::class, 'registerTailnetDnsAccess'))->invoke(null, $disabledScope, '100.109.125.31');
    $tailnetDns = $disabledScope->rules[Policy::marker('tailnet_dns_access', Policy::TAILSCALE_DEVICE)];
    checkRouting($tailnetDns['interface'] === Policy::TAILSCALE_DEVICE &&
        $tailnetDns['from'] === Policy::TAILSCALE_V4 &&
        $tailnetDns['to'] === '100.109.125.31' &&
        $tailnetDns['to_port'] === '53' && $tailnetDns['protocol'] === 'tcp/udp' &&
        $tailnetDns['priority'] > Policy::PRIORITY + 7,
        'Tailnet peers can query router DNS after protected-peer DNS guards.');
    (new ReflectionMethod(Firewall::class, 'registerDirectTailnetInternet'))->invoke(null, $disabledScope, $wan);
    $wanOutput = Policy::marker('tailnet_output', 'wan:inet:blankvpn_tailnet_wan');
    checkRouting(isset($disabledScope->rules[Policy::marker('tailnet_internet', $directId . ':inet')]) &&
        $disabledScope->rules[$wanOutput]['tagged'] === 'blankvpn_tailnet_wan' &&
        $disabledScope->rules[$wanOutput]['from'] === $wan['inet']['address'] &&
        $disabledScope->nat[0]['from'] === Policy::TAILSCALE_V4 &&
        $disabledScope->nat[0]['target'] === $wan['inet']['address'] &&
        !isset($disabledScope->rules[Policy::marker('kill', $directId)]),
        'Disabling Blank VPN keeps native Tailscale exit-node IPv4 on ISP WAN without a kill switch.');
    $noWan = new Plugin();
    (new ReflectionMethod(Firewall::class, 'registerDirectTailnetInternet'))->invoke(null, $noWan, []);
    checkRouting($noWan->rules === [] && $noWan->nat === [],
        'The direct exit-node path requires an available WAN gateway.');
    $saved['tailnetCoverage'] = 'network';
    $saved['tailnetNetworkMode'] = 'full_multi';
    $saved['tailnetNetworkProfile'] = 'us';
    $tailnetScope = Policy::scope($saved, 'tailscale');
    $sharedRules = new Plugin();
    $network->invoke(null, $sharedRules, $localScope, $interfaces, $combinedProfiles, [], $wan);
    $network->invoke(null, $sharedRules, $tailnetScope, $tailnetInterfaces, $combinedProfiles, [], $wan);
    $tailnetBase = Policy::marker('device', 'network:tailscale0');
    checkRouting($sharedRules->rules[$basePass]['interface'] === 'lan' &&
        $sharedRules->rules[$tailnetBase]['from'] === Policy::TAILSCALE_V4 &&
        $sharedRules->rules[$tailnetBase]['gateway'] === 'NORD' &&
        $sharedRules->rules[$tailnetBase]['state-policy'] === 'if-bound' &&
        $sharedRules->rules[Policy::marker('kill_v6', 'network:tailscale0')]['from'] === Policy::TAILSCALE_V6 &&
        $sharedRules->nat[1]['from'] === Policy::TAILSCALE_V4 &&
        $sharedRules->dns[2]['local-port'] === (string)Resolver::scopedPort(Resolver::protectedCombinedPort($chicago), true),
        'Tailscale whole-network routing only matches peer addresses and has dedicated NAT and DNS.');
    $reply = new Plugin();
    (new ReflectionMethod(Firewall::class, 'registerTailnetOutput'))->invoke(null, $reply, $chicago, 'inet',
        'blankvpn_tailnet_tunnel');
    $marker = array_key_first($reply->rules);
    checkRouting($reply->rules[$marker]['from'] === explode('/', $chicago['address'])[0] &&
        $reply->rules[$marker]['direction'] === 'out' && $reply->rules[$marker]['state-policy'] === 'floating' &&
        $reply->rules[$marker]['scrub'] === 'max-mss 1240' &&
        Firewall::forwardedReplyMarkers([$tailnetBase => $sharedRules->rules[$tailnetBase]], [$tailnetBase], $chicago) === [$marker],
        'The route test observes the translated egress state which tracks replies.');
    $loadedPaths = [
        $tailnetBase => ['tag' => 'blankvpn_tailnet_tunnel', 'source' => Policy::TAILSCALE_V4],
        $marker => ['action' => 'pass', 'source' => explode('/', $chicago['address'])[0], 'tagged' => 'blankvpn_tailnet_tunnel']
    ];
    $liveNat = 'nat on ovpnc1 inet from 100.64.0.0/10 to any -> ' . explode('/', $chicago['address'])[0] . " port 1024:65535\n";
    checkRouting(Firewall::tailnetForwardingInstalled($chicago, $loadedPaths, [$tailnetBase], $liveNat, Policy::TAILSCALE_V4) &&
        !Firewall::tailnetForwardingInstalled($chicago, $loadedPaths, [$tailnetBase],
            str_replace('ovpnc1', 'igc0', $liveNat), Policy::TAILSCALE_V4) &&
        !Firewall::tailnetForwardingInstalled($chicago, [$tailnetBase => $loadedPaths[$tailnetBase]],
            [$tailnetBase], $liveNat, Policy::TAILSCALE_V4),
        'The Tailscale VPN test detects missing loaded NAT or return rules independently of a router probe.');
    checkRouting(Operations::serviceStateScopes($tailnetScope, []) === [Policy::TAILSCALE_V4, Policy::TAILSCALE_V6],
        'Tailscale state resets target Tailscale sources even on an Ethernet transit link.');

    $native->disableSNAT = '0';
    $userspace = new Plugin();
    $compileDevice->invoke(null, $userspace, $tailnetSettings, $tailnetInterfaces,
        ['native-peer' => $tailnet], $profiles, [], $diag);
    checkRouting(!isset($userspace->rules[Policy::marker('device', 'native-peer')]) &&
        isset($userspace->rules[Policy::marker('kill', 'native-peer')]),
        'Userspace mode cannot install the native per-peer VPN pass.');
    \OPNsense\Core\Config::$fixture = null;
    $multiAssignment = array_replace($assignment, [
        'mode' => 'multi', 'profile' => '', 'killSwitch' => '1', 'ipv6' => '2001:db8::23'
    ]);
    $deviceMulti = new Plugin();
    $compileDevice->invoke(null, $deviceMulti, $settings, $interfaces, [
        'protected' => $multiAssignment,
        'unprotected' => array_replace($multiAssignment, ['ip' => '192.0.2.24', 'killSwitch' => '0', 'ipv6' => ''])
    ], $profiles, [], $diag);
    checkRouting($deviceMulti->rules[Policy::marker('kill', 'protected')]['from'] === '192.0.2.23' &&
        $deviceMulti->rules[Policy::marker('kill_v6', 'protected')]['from'] === '2001:db8::23' &&
        !isset($deviceMulti->rules[Policy::marker('kill_outage', 'protected:inet')]) &&
        !isset($deviceMulti->rules[Policy::marker('kill', 'unprotected')]) &&
        $deviceMulti->dns[0]['local-port'] === (string)Resolver::PROTECTED_MULTI_PORT,
        'Multi-Path denies unmatched traffic and keeps isolated DNS for opted-in device addresses.');
    $deviceMultiUp = new Plugin();
    $compileDevice->invoke(null, $deviceMultiUp, $settings, $interfaces,
        ['protected' => $multiAssignment], $profiles, $liveHealth, $diag);
    checkRouting(isset($deviceMultiUp->rules[Policy::marker('kill', 'protected')]) &&
        !isset($deviceMultiUp->rules[Policy::marker('kill_outage', 'protected:inet')]) &&
        $deviceMultiUp->dns[0]['local-port'] === (string)Resolver::PROTECTED_MULTI_PORT,
        'Healthy protected Multi-Path keeps a default-deny guard and uses the service-only resolver.');
    checkRouting(Policy::killSwitch($assignment) && !Policy::killSwitch(array_replace($assignment, ['mode' => 'multi'])) &&
        !Policy::killSwitch(array_replace($assignment, ['failure' => 'backup'])),
        'Existing one-exit, backup and Multi-Path policies keep their settings during an upgrade.');
    $unbound = new Plugin();
    $compileDevice->invoke(null, $unbound, $settings, $interfaces, [
        'unbound' => array_replace($assignment, [
            'ip' => '', 'ipv6' => '2001:db8::23', 'bindMac' => '1', 'failure' => 'backup'
        ])
    ], $profiles, [], $diag);
    checkRouting(!isset($unbound->rules[Policy::marker('kill', 'unbound')]) &&
        !isset($unbound->rules[Policy::marker('device', 'unbound')]) &&
        $unbound->rules[Policy::marker('kill_v6', 'unbound')]['from'] === '2001:db8::23' &&
        $unbound->nat === [], 'An unresolved MAC binding drops its IPv4 match and retains its stable IPv6 guard.');
    $native = array_replace($profiles['jp'], [
        'kind' => 'native', 'interface' => 'ovpnc1', 'gateway' => 'NORD', 'address' => '198.51.100.20'
    ]);
    $vpn = new Plugin();
    $compileDevice->invoke(null, $vpn, $settings, $interfaces, ['device-a' => $assignment], ['jp' => $native], [], $diag);
    checkRouting($vpn->rules[Policy::marker('device', 'device-a')]['gateway'] === 'NORD' &&
        $vpn->nat[0]['target'] === '198.51.100.20', 'An attached OpenVPN gateway gets a scoped policy and NAT.');
    $nativeTransition = new Plugin();
    $compileDevice->invoke(null, $nativeTransition, $settings, $interfaces, ['device-a' => $assignment], ['jp' => $native],
        ['jp' => ['reachable' => false, 'source' => '198.51.100.21']], $diag);
    checkRouting(isset($nativeTransition->rules[Policy::marker('device', 'device-a')]),
        'A renewed OpenVPN address can use the installed tunnel pin without inheriting the old address failure.');
    $vpnDown = new Plugin();
    $compileDevice->invoke(null, $vpnDown, $settings, $interfaces, ['device-a' => $assignment],
        ['jp' => array_replace($native, ['owned' => false, 'address' => ''])], [], $diag);
    checkRouting(isset($vpnDown->rules[Policy::marker('kill', 'device-a')]) &&
        !isset($vpnDown->rules[Policy::marker('device', 'device-a')]) && $vpnDown->nat === [],
        'Loss of the native tunnel address keeps the per-IP guard without a route or NAT.');
    $address = ['up' => true, 'unicast' => [['address' => '198.51.100.20']]];
    checkRouting(NativeVpn::sourceAddress('ovpnc1', ['ovpnc1' => $address]) === '198.51.100.20',
        'A native exit needs an active source address.');
    checkRouting(NativeVpn::sourceAddress('ovpnc1', ['ovpnc1' => $address, 'wg3' => $address]) === '',
        'Reject a native exit when its source IP is also bound to a different interface.');
    checkRouting(\OPNsense\BlankVpn\Resolver::freePort(array_map(
        static fn (int $port): array => ['dnsPort' => $port], range(46651, 46655)
    )) === 46680, 'Additional native profiles use ports outside the service and proxy ranges.');
    checkRouting(Resolver::allowedPort(\OPNsense\BlankVpn\ProxyRuntime::FIRST_DNS_PORT +
        \OPNsense\BlankVpn\ProxyRuntime::TOR_SLOT) &&
        Resolver::allowedPort(Resolver::scopedPort(\OPNsense\BlankVpn\ProxyRuntime::FIRST_DNS_PORT +
            \OPNsense\BlankVpn\ProxyRuntime::TOR_SLOT, true)),
        'The dedicated Tor route has distinct local and Tailscale DNS listeners.');
    $proxyUpstreams = new \ReflectionMethod(Resolver::class, 'profileUpstreams');
    $torUpstreams = $proxyUpstreams->invoke(null, [
        'kind' => 'proxy', 'slot' => \OPNsense\BlankVpn\ProxyRuntime::TOR_SLOT, 'proxyDns' => 47211
    ]);
    checkRouting(in_array('server=127.0.0.1#47211', $torUpstreams, true) &&
        in_array('server=/onion/127.0.0.1#9053', $torUpstreams, true),
        'Tor routes must resolve .onion names through Tor DNSPort while keeping ordinary DNS on the proxy.');
    $blocked = new Plugin();
    $compileDevice->invoke(null, $blocked, $settings, $interfaces, ['device-a' => array_replace($assignment,
        ['mode' => 'blocked', 'profile' => '', 'ipv6' => '2001:db8::23'])], $profiles, [], $diag);
    checkRouting(!isset($blocked->rules[Policy::marker('device', 'device-a')]) &&
        $blocked->rules[Policy::marker('kill', 'device-a')]['from'] === '192.0.2.23' &&
        $blocked->rules[Policy::marker('kill', 'device-a')]['to_not'] === true &&
        $blocked->rules[Policy::marker('kill_v6', 'device-a')]['from'] === '2001:db8::23' &&
        $blocked->rules[Policy::marker('blocked_proxy', 'device-a:inet:9050')]['to_port'] === '9050' &&
        $blocked->rules[Policy::marker('blocked_proxy', 'device-a:inet:19050')]['to_port'] === '19050' &&
        $blocked->rules[Policy::marker('blocked_proxy', 'device-a:inet6:9050')]['from'] === '2001:db8::23' &&
        $blocked->rules[Policy::marker('blocked_tailnet', 'device-a:inet')]['to'] === Policy::TAILSCALE_V4 &&
        $blocked->rules[Policy::marker('blocked_proxy', 'device-a:inet:9050')]['priority'] <
            $blocked->rules[Policy::marker('kill', 'device-a')]['priority'],
        'Blocked mode denies direct internet and router-hosted Tor or Tailscale proxy access.');
    $wholeBlocked = new Plugin();
    $network->invoke(null, $wholeBlocked, array_replace($networkSettings, [
        'networkMode' => 'blocked', 'networkProfile' => '', 'networkKillSwitch' => false
    ]), $interfaces, $profiles, []);
    checkRouting($wholeBlocked->rules[Policy::marker('blocked_proxy', 'network:lan:inet:9050')]['from'] === 'any' &&
        $wholeBlocked->rules[Policy::marker('blocked_tailnet', 'network:lan:inet')]['to'] === Policy::TAILSCALE_V4,
        'Whole-Network Blocked mode denies Tor and Tailscale relay access for every LAN client.');
    $blockedLan = ['device-a' => array_replace($assignment, [
        'mode' => 'blocked', 'profile' => '', 'killSwitch' => '0', 'ipv6' => ''
    ])];
    $blockedSettings = array_replace($settings, ['coverage' => 'device', 'tailscaleInterfaces' => []]);
    $sharedBlocked = new Plugin();
    $sharedLan->invoke(null, $sharedBlocked, $interfaces, $blockedSettings, $blockedLan, $diag);
    checkRouting(Policy::killSwitchIpv6Interfaces($blockedSettings, $blockedLan) === ['lan'] &&
        isset($sharedBlocked->rules[Policy::marker('kill_interface_v6', 'lan')]) &&
        !isset($sharedBlocked->rules[Policy::marker('kill_unbound_v4', 'lan')]),
        'A blocked LAN device prevents unknown privacy IPv6 from leaving without blocking other IPv4 clients.');
    $scoped = new Plugin();
    $compileSmart->invoke(null, $scoped, $settings + ['smartAssignedOnly' => true], $interfaces, $services, $profiles, []);
    checkRouting(!isset($scoped->rules[$smartScope]) && $scoped->dns === [],
        'Per-device Multi-Path does not classify or redirect unassigned devices.');
    checkRouting(Policy::tailnetAddress('100.101.102.103') && Policy::tailnetAddress('fd7a:115c:a1e0::23', true) &&
        !Policy::tailnetAddress('192.0.2.23'), 'Validate both Tailscale peer address families.');
    checkRouting(!array_key_exists('hostname', Policy::settings(new BlankVpn())) &&
        !array_key_exists('dashboardBind', Policy::settings(new BlankVpn())),
        'Dashboard access must not depend on a saved alias or selected bind address.');
    $magic = ['BackendState' => 'Running', 'Self' => ['DNSName' => 'opnsense.tailnet.ts.net.'],
        'CurrentTailnet' => ['MagicDNSEnabled' => true]];
    checkRouting(\OPNsense\BlankVpn\Resolver::magicDnsFromStatus($magic) === 'opnsense.tailnet.ts.net' &&
        \OPNsense\BlankVpn\Resolver::magicDnsFromStatus(array_replace($magic, ['BackendState' => 'Stopped'])) === '',
        'Use the connected node’s MagicDNS hostname.');
    $webGui = new SimpleXMLElement('<opnsense><system><webgui><althostnames>router.home.arpa</althostnames></webgui></system></opnsense>');
    checkRouting(\OPNsense\BlankVpn\Resolver::allowDashboardHostname($webGui, 'opnsense.tailnet.ts.net') &&
        !\OPNsense\BlankVpn\Resolver::allowDashboardHostname($webGui, 'opnsense.tailnet.ts.net') &&
        (string)$webGui->system->webgui->althostnames === 'router.home.arpa opnsense.tailnet.ts.net',
        'Allow the new dashboard hostname without overwriting aliases.');
    $diag->reserved = false;
    $moved = new Plugin();
    $compileDevice->invoke(null, $moved, $settings, $interfaces, ['device-a' => $assignment], $profiles, [], $diag);
    checkRouting(isset($moved->rules[Policy::marker('kill', 'device-a')]) &&
        !isset($moved->rules[Policy::marker('device', 'device-a')]), 'A missing reservation must not fall through to WAN.');
    $youtube = ['video' => ['id' => 'video', 'domains' => ['youtube.com'], 'profile' => 'jp']];
    $youtubeTable = SmartRouting::table($youtube['video']);
    $cacheTables = new ReflectionMethod(SmartRouting::class, 'cacheableTables');
    $bothScopes = ['scopes' => [
        ['enabled' => true, 'smartInterfaces' => ['lan'], 'coverage' => 'device'],
        ['enabled' => true, 'smartInterfaces' => ['tailscale0'], 'coverage' => 'device']
    ]];
    checkRouting($cacheTables->invoke(null, $bothScopes, $youtube) === [$youtubeTable],
        'Local and Tailscale share one persisted Multi-Path destination table.');
    $managedVideo = ['id' => \OPNsense\BlankVpn\YouTubeRules::ID, 'managed' => true,
        'profile' => 'jp', 'domains' => ['googlevideo.com', '198.51.100.0/24']];
    $learnedVideo = SmartRouting::table($managedVideo);
    $staticVideo = SmartRouting::addressTable($managedVideo);
    $cachedVideo = $cacheTables->invoke(null, $bothScopes, [$managedVideo]);
    checkRouting($cachedVideo === [$learnedVideo] &&
        SmartRouting::restorableLearned(['version' => 1, 'savedAt' => 1600000000, 'tables' => [
            $learnedVideo => ['142.185.8.140'], $staticVideo => ['8.8.8.8']
        ]], $cachedVideo, 1600000001) === [$learnedVideo => ['142.185.8.140']],
        'Managed YouTube restores only its DNS-learned addresses across both scopes.');
    foreach ([
        ['profile' => SmartRouting::BYPASS], ['profile' => ''], ['domains' => ['198.51.100.0/24']],
        ['id' => \OPNsense\BlankVpn\GoogleRules::ID]
    ] as $override) {
        checkRouting($cacheTables->invoke(null, $bothScopes, [$override + $managedVideo]) === [],
            'Bypass, unassigned, static-only and unrelated managed lists must stay out of the YouTube cache.');
    }
    $saved = ['version' => 1, 'savedAt' => 1600000000,
        'tables' => [$youtubeTable => ['142.185.8.140'], 'bvs_' . str_repeat('f', 24) => ['8.8.8.8']]];
    checkRouting(SmartRouting::restorableLearned($saved, [$youtubeTable], 1600000001) ===
        [$youtubeTable => ['142.185.8.140']] &&
        SmartRouting::restorableLearned($saved, [$youtubeTable], 1600000000 + SmartRouting::TABLE_MAX_AGE + 1) === [] &&
        SmartRouting::restorableLearned(array_replace($saved, ['tables' => [$youtubeTable => ['192.168.2.1']]]),
            [$youtubeTable], 1600000001) === [],
        'Boot recovery accepts only fresh public destinations in the current service table.');
    checkRouting(SmartRouting::testHostname(['.cn', 'youtube.com']) === 'www.youtube.com',
        'The test uses the actual YouTube hostname within the saved list.');
    checkRouting(SmartRouting::dnsDirectives($youtube, $profiles, [], Resolver::SERVICE_PORT) === [
        'server=/youtube.com/127.0.0.1#' . Resolver::SERVICE_PORT
    ], 'The base resolver delegates only matching names to the service resolver.');
    $youtubeDirectives = SmartRouting::dnsDirectives($youtube, $profiles, forwardOnly: true);
    checkRouting(in_array("ipset=/youtube.com/{$youtubeTable}", $youtubeDirectives, true) &&
        in_array('server=/youtube.com/127.0.0.1#' . $profiles['jp']['dnsPort'], $youtubeDirectives, true) &&
        !in_array('server=/youtube.com/127.0.0.1#' . Resolver::SERVICE_PORT, $youtubeDirectives, true),
        'The service resolver learns addresses through the exit-specific DNS listener.');
    $dnsId = Policy::marker('dns', 'network:lan:inet');
    $dnsPort = Resolver::combinedPort($profiles['jp']);
    $rules = Firewall::parseLoadedRules("pass quick on igc1 inet proto udp from any to 127.0.0.1 port = {$dnsPort} "
        . "label \"{$dnsId}\" tagged {$dnsId}\n");
    $nat = "rdr on igc1 inet proto udp from any to any port = domain tag {$dnsId} -> 127.0.0.1 port {$dnsPort}\n";
    checkRouting(Firewall::dnsRedirectLoaded($rules, $nat, 'network:lan', $dnsPort, 'inet') &&
        !Firewall::dnsRedirectLoaded($rules, '', 'network:lan', $dnsPort, 'inet') &&
        !Firewall::dnsRedirectLoaded($rules, $nat, 'network:lan', $dnsPort + 1, 'inet'),
        'A filter pass, redirect tag, and correct listener port must all be present.');
    $guardPath = new ReflectionMethod(Firewall::class, 'verifyServicePath');
    $scopeTag = Policy::marker('smart', 'lan');
    $passLine = "pass in quick on igc1 inet route-to (wg0 10.64.0.1) from any to <{$table}> "
        . "flags S/SA keep state label \"{$netflixPass}\" tag blankvpn_tunnel_only tagged {$scopeTag}\n";
    $guardLine = "block drop in quick on igc1 inet from any to <{$table}> label \"{$netflixKill}\" tagged {$scopeTag}\n";
    $path = Firewall::parseLoadedRules($passLine . $guardLine);
    $guardPath->invoke(null, $path, array_flip(array_keys($path)), 'service', 'streaming:lan', $scopeTag, $table);
    foreach ([$guardLine . $passLine, $passLine . str_replace('quick on', 'on', $guardLine)] as $invalidPath) {
        $path = Firewall::parseLoadedRules($invalidPath);
        try {
            $guardPath->invoke(null, $path, array_flip(array_keys($path)), 'service', 'streaming:lan', $scopeTag, $table);
            checkRouting(false, 'A shadowed tunnel pass or non-quick guard must be rejected.');
        } catch (\RuntimeException $error) {
            checkRouting(str_starts_with($error->getMessage(), 'A Multi-Path '), 'Reject unsafe live rule shape.');
        }
    }
    checkRouting(Resolver::answerAddresses(";; ANSWER SECTION:\nwww.youtube.com. 60 IN CNAME video.example.\n"
        . "video.example. 10 IN A 192.0.2.10\nvideo.example. 10 IN A 192.0.2.20\n\n;; ADDITIONAL SECTION:\n"
        . "unrelated.example. 10 IN A 203.0.113.2\n") === ['192.0.2.10', '192.0.2.20'],
        'The diagnostic uses address records in the answer section after CNAMEs.');
    echo "Multi-Path and per-IP policy fixtures passed.\n";
}
