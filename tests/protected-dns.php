<?php

declare(strict_types=1);

use OPNsense\BlankVpn\Policy;
use OPNsense\BlankVpn\ProxyRuntime;
use OPNsense\BlankVpn\Resolver;
use OPNsense\BlankVpn\SmartRouting;

foreach (['Policy', 'ChinaRules', 'YouTubeRules', 'RepositoryRules', 'AppleRules', 'GoogleRules', 'NetflixRules', 'ProxyRuntime', 'Resolver', 'SmartRouting'] as $class) {
    require __DIR__ . '/../src/opnsense/mvc/app/library/OPNsense/BlankVpn/' . $class . '.php';
}

function checkDnsPlan(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

$plan = new ReflectionMethod(Resolver::class, 'listenerPlan');
$settings = [
    'enabled' => true, 'coverage' => 'network', 'networkMode' => 'full_multi',
    'networkKillSwitch' => true, 'networkProfile' => 'base', 'interfaces' => ['lan'],
    'smartInterfaces' => ['lan'], 'deviceMultiInterfaces' => [], 'strictInterfaces' => [],
    'smartAssignedOnly' => false,
];
$base = ['dnsPort' => 46651, 'address' => '10.64.0.9/32', 'dns' => ['10.64.0.1'], 'interface' => 'wg3'];
$otherExit = ['dnsPort' => 46652, 'address' => '10.64.0.9/32', 'dns' => ['10.64.0.1'],
    'interface' => 'wg4', 'peerKey' => 'second-relay'];
[$firstStart, $firstEnd] = Resolver::dnsSourcePorts($base);
[$secondStart, $secondEnd] = Resolver::dnsSourcePorts($otherExit);
checkDnsPlan($firstEnd < $secondStart && $firstStart >= 1024 && $secondEnd < 53000 &&
    Resolver::probeSourcePorts($base)[1] < Resolver::probeSourcePorts($otherExit)[0] &&
    Resolver::subscriptionSourcePorts($base)[1] < Resolver::subscriptionSourcePorts($otherExit)[0],
    'Two exits sharing a tunnel address require disjoint DNS, HTTPS probe, and subscription source ports.');
$proxy = ProxyRuntime::route('video', 0, str_repeat('a', 64), 'Video', 'mihomo', 'socks5');
$profiles = ['base' => $base, 'video' => $proxy];
$routed = ['id' => 'video', 'profile' => 'video', 'domains' => ['video.example.net']];
$bypass = ['id' => 'direct', 'profile' => SmartRouting::BYPASS, 'domains' => ['direct.example.org']];
$lists = ['video' => $routed, 'direct' => $bypass];
$wan = ['9.9.9.9@192.0.2.9'];
$serviceRoute = Policy::marker('service', 'video:lan');
$serviceGuard = Policy::marker('service_guard', 'video:lan');
$scope = Policy::marker('combined_scope', 'lan');
$tag = Policy::marker('smart', 'lan');
$liveRules = [
    $scope => ['tag' => $tag],
    $serviceRoute => ['action' => 'pass', 'table' => SmartRouting::table($routed),
        'gateway' => $proxy['interface'], 'tagged' => $tag],
    $serviceGuard => ['action' => 'block', 'table' => SmartRouting::table($routed), 'tagged' => $tag],
];
$makePlan = static fn (
    array $settings, array $assignments = [], bool $fallback = false, ?array $savedLists = null, ?array $loaded = null
): array => $plan->invoke(null, $settings, 'blankvpn.home.arpa', '192.0.2.1', $assignments,
    $profiles, $savedLists ?? $lists, $wan, $fallback, false, $loaded ?? $liveRules);

$combinedPort = Resolver::protectedCombinedPort($base);
$protectedPort = Resolver::protectedPort($base);
$torrentPort = Resolver::torrentPort($base);
$protectedMulti = Resolver::PROTECTED_MULTI_PORT;
$ports = [$base['dnsPort'], Resolver::combinedPort($base), $combinedPort, $protectedPort,
    $torrentPort, $protectedMulti, $proxy['proxyDns']];
checkDnsPlan(count(array_unique($ports)) === count($ports) &&
    Resolver::allowedPort($combinedPort) && Resolver::allowedPort($protectedPort) &&
    Resolver::allowedPort($torrentPort) && Resolver::allowedPort($protectedMulti) &&
    Resolver::protectedPort([]) === 0 && Resolver::protectedCombinedPort([]) === 0,
    'Protected DNS listeners must use distinct valid ports.');

$torrentSettings = array_replace($settings, ['coverage' => 'device']);
$torrentAssignment = ['interface' => 'lan', 'ip' => '192.0.2.206', 'mode' => 'full',
    'profile' => 'base', 'failure' => 'block', 'killSwitch' => '1', 'torrentMode' => '1'];
$torrentPlan = $makePlan($torrentSettings, ['nas' => $torrentAssignment]);
checkDnsPlan(isset($torrentPlan[$torrentPort]) &&
    str_contains($torrentPlan[$torrentPort], "\nserver=10.64.0.1@10.64.0.9\n") &&
    !str_contains($torrentPlan[$torrentPort], 'direct.example.org') &&
    !str_contains($torrentPlan[$torrentPort], '9.9.9.9@192.0.2.9') &&
    preg_match('/^min-port=([0-9]+)$/m', $torrentPlan[$torrentPort]) === 1 &&
    str_contains($torrentPlan[$protectedPort], 'direct.example.org'),
    'Torrent Mode has a dedicated protected DNS listener with no WAN Bypass upstream.');

$wholeCombined = $makePlan($settings);
checkDnsPlan(str_contains($wholeCombined[$combinedPort], "\nmin-port={$firstStart}\n") === false &&
    preg_match('/^min-port=([0-9]+)$/m', $wholeCombined[$combinedPort]) === 1 &&
    preg_match('/^max-port=([0-9]+)$/m', $wholeCombined[$combinedPort]) === 1,
    'A tunnel DNS listener binds a dedicated source-port range.');
checkDnsPlan(!isset($wholeCombined[Resolver::FALLBACK_PORT]) && !isset($wholeCombined[Resolver::SERVICE_PORT]) &&
    str_contains($wholeCombined[$combinedPort], "\nserver=10.64.0.1@10.64.0.9\n") &&
    str_contains($wholeCombined[$combinedPort], "\nserver=/video.example.net/127.0.0.1#{$protectedMulti}\n") &&
    str_contains($wholeCombined[$combinedPort], "\nserver=/direct.example.org/9.9.9.9@192.0.2.9\n") &&
    !str_contains($wholeCombined[$combinedPort], "\nserver=9.9.9.9@192.0.2.9\n") &&
    !str_contains(implode('', $wholeCombined), '127.0.0.1#53'),
    'Protected combined coverage sends only explicit Bypass names to WAN DNS.');
checkDnsPlan(str_contains($wholeCombined[$protectedMulti],
    "\nipset=/video.example.net/" . SmartRouting::table($routed) . "\n") &&
    str_contains($wholeCombined[$protectedMulti], "\nserver=/video.example.net/127.0.0.1#{$proxy['dnsPort']}\n") &&
    str_contains($wholeCombined[$proxy['dnsPort']], "\nserver=127.0.0.1#{$proxy['proxyDns']}\n") &&
    !preg_match('/^server=[^\/]/m', $wholeCombined[$protectedMulti]),
    'Protected Multi-Path learns the routed suffix through its dedicated exit DNS listener.');
checkDnsPlan(str_contains($wholeCombined[Resolver::LOCAL_PORT], "\nlisten-address=127.0.0.1,::1\n") &&
    str_contains($wholeCombined[Resolver::LOCAL_PORT], "\nlog-async=16\n") &&
    str_contains($wholeCombined[Resolver::LOCAL_PORT], "\nserver=/direct.example.org/9.9.9.9@192.0.2.9\n") &&
    !str_contains($wholeCombined[Resolver::LOCAL_PORT], "\nserver=9.9.9.9@192.0.2.9\n"),
    'The outage resolver answers explicit Bypass names without a general public upstream.');

$downList = ['id' => 'down', 'profile' => 'stopped', 'domains' => ['stopped.example.org', '198.18.0.2/32']];
$downLists = $lists + ['down' => $downList];
$partial = $makePlan($settings, savedLists: $downLists);
checkDnsPlan(str_contains($partial[$combinedPort], "\nserver=10.64.0.1@10.64.0.9\n") &&
    str_contains($partial[$combinedPort], "\nserver=/video.example.net/127.0.0.1#{$protectedMulti}\n") &&
    str_contains($partial[$protectedMulti], "\nserver=/video.example.net/127.0.0.1#{$proxy['dnsPort']}\n") &&
    str_contains($partial[$combinedPort], "\nlocal=/stopped.example.org/\n") &&
    str_contains($partial[$protectedMulti], "\nlocal=/stopped.example.org/\n"),
    'A failed service is kept local while other suffixes and the base still use their assigned DNS.');
$noServices = $makePlan($settings, savedLists: []);
checkDnsPlan(str_contains($noServices[$combinedPort], "\nserver=10.64.0.1@10.64.0.9\n") &&
    !preg_match('/^server=/m', $noServices[$protectedMulti]),
    'Combined routing with no override lists still uses the selected base DNS.');
$guardMissing = $makePlan($settings, loaded: array_diff_key($liveRules, [$serviceGuard => true]));
$scopeMissing = $makePlan($settings, loaded: array_diff_key($liveRules, [$scope => true]));
$incorrectGateway = $liveRules;
$incorrectGateway[$serviceRoute]['gateway'] = 'igc0';
$wrongTable = $liveRules;
$wrongTable[$serviceGuard]['table'] = 'bvs_stale';
foreach ([$guardMissing, $scopeMissing, $makePlan($settings, loaded: $incorrectGateway),
    $makePlan($settings, loaded: $wrongTable)] as $badRules) {
    checkDnsPlan(str_contains($badRules[$combinedPort], "\nlocal=/video.example.net/\n") &&
        !str_contains($badRules[$combinedPort], "\nserver=/video.example.net/") &&
        !str_contains($badRules[$protectedMulti], "\nserver=/video.example.net/"),
        'Protected service DNS needs a live pass through its selected tunnel with the matching fallback guard.');
}
$mixed = $routed;
$mixed['domains'][] = '198.18.0.3/32';
$mixedRules = [
    $scope => $liveRules[$scope],
    Policy::marker('service_dns', 'video:lan') => $liveRules[$serviceRoute],
    Policy::marker('service_dns_guard', 'video:lan') => $liveRules[$serviceGuard],
];
$mixedPlan = $makePlan($settings, savedLists: ['video' => $mixed], loaded: $mixedRules);
checkDnsPlan(str_contains($mixedPlan[$combinedPort], "\nserver=/video.example.net/127.0.0.1#{$protectedMulti}\n"),
    'Mixed service lists use the same live learned-destination protection as domain-only lists.');

$wholeMulti = $makePlan(array_replace($settings, ['networkMode' => 'multi']));
checkDnsPlan(isset($wholeMulti[$protectedMulti]) && !isset($wholeMulti[SmartRouting::PORT]) &&
    str_contains($wholeMulti[Resolver::LOCAL_PORT], "\nserver=/direct.example.org/9.9.9.9@192.0.2.9\n") &&
    !str_contains($wholeMulti[Resolver::LOCAL_PORT], "\nserver=9.9.9.9@192.0.2.9\n"),
    'Protected Whole-Network Multi-Path uses WAN DNS only for explicit Bypass names.');

$nativeService = ['id' => 'native', 'profile' => 'native', 'domains' => ['channel4.example.net']];
$nativeTable = SmartRouting::table($nativeService);
$nativeRules = [
    $scope => ['tag' => $tag],
    Policy::marker('service', 'native:lan') => ['action' => 'pass', 'table' => $nativeTable,
        'gateway' => $otherExit['interface'], 'tagged' => $tag],
    Policy::marker('service_guard', 'native:lan') => ['action' => 'block', 'table' => $nativeTable,
        'tagged' => $tag],
];
$nativeProfiles = $profiles + ['native' => $otherExit];
$nativePlan = static fn (bool $kill): array => $plan->invoke(null,
    array_replace($settings, ['networkMode' => 'multi', 'networkKillSwitch' => $kill]),
    'blankvpn.home.arpa', '192.0.2.1', [], $nativeProfiles,
    ['native' => $nativeService], $wan, false, false, $nativeRules);
foreach ([[$nativePlan(true), $protectedMulti], [$nativePlan(false), Resolver::SERVICE_PORT]] as [$result, $servicePort]) {
    checkDnsPlan(isset($result[$otherExit['dnsPort']]) &&
        str_contains($result[$servicePort], "\nserver=/channel4.example.net/127.0.0.1#{$otherExit['dnsPort']}\n") &&
        str_contains($result[$otherExit['dnsPort']], "\nmin-port={$secondStart}\n") &&
        preg_match('/^max-port=([0-9]+)$/m', $result[$otherExit['dnsPort']], $maxPort) === 1 &&
        (int)$maxPort[1] >= $secondStart && (int)$maxPort[1] <= $secondEnd &&
        str_contains($result[$otherExit['dnsPort']], "\nserver=10.64.0.1@10.64.0.9\n") &&
        !str_contains($result[$servicePort], '10.64.0.1@10.64.0.9'),
        'A routed service must forward through its own source-bound VPN DNS listener.');
}
$tailNativeTag = Policy::marker('smart', 'tailscale0');
$tailNativeRules = [
    Policy::marker('combined_scope', 'tailscale0') => ['tag' => $tailNativeTag],
    Policy::marker('service', 'native:tailscale0') => ['action' => 'pass', 'table' => $nativeTable,
        'gateway' => $otherExit['interface'], 'tagged' => $tailNativeTag],
    Policy::marker('service_guard', 'native:tailscale0') => ['action' => 'block', 'table' => $nativeTable,
        'tagged' => $tailNativeTag],
];
$tailNative = $plan->invoke(null, array_replace($settings, [
    'scope' => 'tailscale', 'networkMode' => 'multi', 'networkKillSwitch' => false,
    'interfaces' => ['tailscale0'], 'smartInterfaces' => ['tailscale0']
]), 'blankvpn.home.arpa', '192.0.2.1', [], $nativeProfiles,
    ['native' => $nativeService], $wan, false, false, $tailNativeRules);
$tailServicePort = Resolver::scopedPort(Resolver::SERVICE_PORT, true);
$tailNativePort = Resolver::scopedPort($otherExit['dnsPort'], true);
checkDnsPlan(isset($tailNative[$tailServicePort], $tailNative[$tailNativePort]) &&
    str_contains($tailNative[$tailServicePort], "\nserver=/channel4.example.net/127.0.0.1#{$tailNativePort}\n") &&
    str_contains($tailNative[$tailNativePort], "\nserver=10.64.0.1@10.64.0.9\n") &&
    preg_match('/^min-port=([0-9]+)$/m', $tailNative[$tailNativePort], $tailMin) === 1 &&
    (int)$tailMin[1] >= $secondStart && (int)$tailMin[1] <= $secondEnd,
    'Tailscale Multi-Path uses its own source-bound VPN DNS listener.');

$wholeFull = $makePlan(array_replace($settings, ['networkMode' => 'full']));
checkDnsPlan(str_contains($wholeFull[$protectedPort], "\nlisten-address=127.0.0.1,::1\n") &&
    str_contains($wholeFull[$protectedPort], "\nserver=10.64.0.1@10.64.0.9\n") &&
    str_contains($wholeFull[$protectedPort], "\nserver=/direct.example.org/9.9.9.9@192.0.2.9\n"),
    'Protected single-tunnel DNS resolves explicit Bypass names over the WAN.');
$wholeProxy = $makePlan(array_replace($settings, ['networkMode' => 'full', 'networkProfile' => 'video']));
checkDnsPlan(str_contains($wholeProxy[Resolver::protectedPort($proxy)],
    "\nserver=127.0.0.1#{$proxy['proxyDns']}\n") &&
    str_contains($wholeProxy[Resolver::protectedPort($proxy)], "\nserver=/direct.example.org/9.9.9.9@192.0.2.9\n"),
    'A protected proxy base uses its proxy DNS except for explicit Bypass names.');

$verifyProfiles = new ReflectionMethod(Resolver::class, 'verifiedDnsProfiles');
$dnsMarker = Policy::marker('dns_out', 'base10.64.0.1');
$dnsRules = [
    $dnsMarker => ['action' => 'pass', 'gateway' => 'wg3', 'source' => '10.64.0.9'],
    $dnsMarker . '_block' => ['action' => 'block', 'source' => '10.64.0.9'],
];
$dnsProfiles = ['base' => $base + ['interface' => 'wg3']] + $profiles;
checkDnsPlan($verifyProfiles->invoke(null, $dnsProfiles, $dnsRules)['base']['dns'] === ['10.64.0.1'],
    'A native DNS server requires the installed tunnel route and source-specific guard.');
$groupDnsMarker = Policy::marker('dns_out', 'active-member10.64.0.1');
$groupDnsRules = [
    $groupDnsMarker => ['action' => 'pass', 'gateway' => 'wg3', 'source' => '10.64.0.9'],
    $groupDnsMarker . '_block' => ['action' => 'block', 'source' => '10.64.0.9'],
];
$groupAlias = $base + ['id' => 'active-member'];
checkDnsPlan($verifyProfiles->invoke(null, ['group-example' => $groupAlias], $groupDnsRules)
    ['group-example']['dns'] === ['10.64.0.1'],
    'A saved group resolves through the active member profile’s verified DNS route.');
$wrongRoute = $dnsRules;
$wrongRoute[$dnsMarker]['gateway'] = 'igc0';
checkDnsPlan($verifyProfiles->invoke(null, $dnsProfiles, $wrongRoute)['base']['dns'] === [] &&
    $verifyProfiles->invoke(null, $dnsProfiles, [$dnsMarker => $dnsRules[$dnsMarker]])['base']['dns'] === [],
    'A native DNS server is suppressed if its guard is missing or the egress interface changed.');
$dnsProfiles['base']['disabled'] = true;
checkDnsPlan($verifyProfiles->invoke(null, $dnsProfiles, $dnsRules)['base']['dns'] === [],
    'A disabled tunnel never contributes DNS upstreams, even if old rules remain.');
$disabledProxy = $verifyProfiles->invoke(null, ['video' => $proxy + ['disabled' => true]], [])['video'];
$profileUpstreams = new ReflectionMethod(Resolver::class, 'profileUpstreams');
checkDnsPlan($profileUpstreams->invoke(null, $disabledProxy) === [],
    'A disabled proxy renders no malformed loopback upstream.');

$deviceSettings = array_replace($settings, ['coverage' => 'device']);
$assignments = [
    ['interface' => 'lan', 'profile' => 'base', 'mode' => 'full', 'killSwitch' => '1', 'failure' => 'block'],
    ['interface' => 'lan', 'profile' => 'base', 'mode' => 'full', 'killSwitch' => '0', 'failure' => 'wan'],
    ['interface' => 'lan', 'profile' => 'base', 'mode' => 'full_multi', 'failure' => 'block'],
    ['interface' => 'lan', 'profile' => '', 'mode' => 'multi', 'killSwitch' => '1', 'failure' => 'block'],
];
$devices = $makePlan($deviceSettings, $assignments);
checkDnsPlan(str_contains($devices[$base['dnsPort']], 'server=/direct.example.org/9.9.9.9@192.0.2.9') &&
    str_contains($devices[SmartRouting::PORT], "\nserver=127.0.0.1#53\n") &&
    str_contains($devices[$protectedPort], 'server=/direct.example.org/9.9.9.9@192.0.2.9') &&
    str_contains($devices[$combinedPort], 'server=/direct.example.org/9.9.9.9@192.0.2.9') &&
    !str_contains($devices[$protectedMulti], "\nserver=9.9.9.9@192.0.2.9\n") &&
    str_contains($devices[$protectedMulti], 'server=/video.example.net/'),
    'Protected and unprotected devices keep separate DNS paths with the same explicit Bypass exception.');

$uncheckedDevice = ['interface' => 'lan', 'profile' => 'base', 'mode' => 'full_multi',
    'killSwitch' => '0', 'failure' => 'wan'];
$mixedDevices = [...$assignments, $uncheckedDevice];
$scoped = new ReflectionMethod(Resolver::class, 'scopedListenerPlan');
$devicePlan = $scoped->invoke(null, ['scopes' => [$deviceSettings + ['scope' => 'local']]],
    'blankvpn.home.arpa', '192.0.2.1', $mixedDevices, $profiles, ['video' => $routed], $wan, $liveRules,
    ['base' => ['reachable' => false]]);
checkDnsPlan(isset($devicePlan[$combinedPort], $devicePlan[Resolver::combinedPort($base)],
    $devicePlan[Resolver::COMBINED_FALLBACK_PORT]) &&
    str_contains($devicePlan[Resolver::COMBINED_FALLBACK_PORT], "\nserver=9.9.9.9@192.0.2.9\n") &&
    str_contains($devicePlan[Resolver::COMBINED_FALLBACK_PORT], 'server=/video.example.net/') &&
    !str_contains($devicePlan[$combinedPort], '9.9.9.9') &&
    str_contains($devicePlan[Resolver::combinedPort($base)], 'server=/video.example.net/'),
    'Mixed combined devices retain protected DNS and give only unchecked devices a classified WAN fallback listener.');

$unchecked = $makePlan(array_replace($settings, ['networkKillSwitch' => false]), fallback: true);
checkDnsPlan(str_contains($unchecked[Resolver::COMBINED_FALLBACK_PORT], "\nserver=9.9.9.9@192.0.2.9\n") &&
    !isset($unchecked[$combinedPort]), 'Unchecked Whole-Network coverage can retain explicit WAN DNS fallback.');

$tailnet = array_replace($settings, ['scope' => 'tailscale', 'interfaces' => ['tailscale0'], 'smartInterfaces' => ['tailscale0']]);
$localOnly = $routed + ['scope' => 'local'];
$tailnetOnly = ['id' => 'remote', 'profile' => 'video', 'domains' => ['remote.example.net'], 'scope' => 'tailscale'];
$remoteTag = Policy::marker('smart', 'tailscale0');
$remoteTable = SmartRouting::table($tailnetOnly);
$rules = $liveRules + [
    Policy::marker('service', 'remote:lan') => [
        'action' => 'pass', 'table' => $remoteTable, 'gateway' => $proxy['interface'], 'tagged' => $tag
    ],
    Policy::marker('service_guard', 'remote:lan') => [
        'action' => 'block', 'table' => $remoteTable, 'tagged' => $tag
    ],
    Policy::marker('combined_scope', 'tailscale0') => ['tag' => $remoteTag],
    Policy::marker('service', 'video:tailscale0') => [
        'action' => 'pass', 'table' => SmartRouting::table($routed),
        'gateway' => $proxy['interface'], 'tagged' => $remoteTag
    ],
    Policy::marker('service_guard', 'video:tailscale0') => [
        'action' => 'block', 'table' => SmartRouting::table($routed), 'tagged' => $remoteTag
    ],
    Policy::marker('service', 'remote:tailscale0') => [
        'action' => 'pass', 'table' => $remoteTable, 'gateway' => $proxy['interface'], 'tagged' => $remoteTag
    ],
    Policy::marker('service_guard', 'remote:tailscale0') => [
        'action' => 'block', 'table' => $remoteTable, 'tagged' => $remoteTag
    ],
];
$both = $scoped->invoke(null, ['scopes' => [$settings + ['scope' => 'local'], $tailnet]],
    'blankvpn.home.arpa', '192.0.2.1', [], $profiles, ['video' => $localOnly, 'remote' => $tailnetOnly],
    $wan, $rules, ['base' => ['reachable' => false]]);
$remotePort = Resolver::scopedPort($combinedPort, true);
checkDnsPlan(Resolver::allowedPort($remotePort) &&
    str_contains($both[$combinedPort], 'server=/video.example.net/') &&
    str_contains($both[$combinedPort], 'server=/remote.example.net/') &&
    str_contains($both[$remotePort], 'server=/remote.example.net/') &&
    str_contains($both[$remotePort], 'server=/video.example.net/') &&
    str_contains($both[Resolver::scopedPort($protectedMulti, true)],
        'server=/remote.example.net/127.0.0.1#' . Resolver::scopedPort($proxy['dnsPort'], true)) &&
    str_contains($both[Resolver::scopedPort($proxy['dnsPort'], true)],
        'server=127.0.0.1#' . $proxy['proxyDns']) &&
    !str_contains($both[$remotePort] . $both[$combinedPort], '10.64.0.1@'),
    'A shared base can fail while both networks retain every routed DNS override on their own listeners.');

$table = SmartRouting::table($routed);
$other = 'bvs_' . str_repeat('a', 24);
$anchor = 'bvs_' . str_repeat('b', 24);
$bypassTable = SmartRouting::bypassTable([$bypass]);
$parseStats = new ReflectionMethod(SmartRouting::class, 'parseLearnedTableStats');
$stats = $parseStats->invoke(null, "-pa-r--\t{$table}\n\tAddresses:   34285\n" .
    "-pa----\t{$other}\n\tAddresses:   45\n" .
    "-pa----\t{$anchor}\ttest-anchor\n\tAddresses:   9\n" .
    "-pa--h-\t{$bypassTable}\n\tAddresses:   0\n" .
    "-pa----\tcustom_table\n\tAddresses:   17\n");
checkDnsPlan($stats === [
    $table => ['count' => 34285, 'referenced' => true],
    $other => ['count' => 45, 'referenced' => false],
    $bypassTable => ['count' => 0, 'referenced' => true],
], 'Read counts without dumping addresses, excluding tables under PF anchors and non-plugin tables.');
$orphans = new ReflectionMethod(SmartRouting::class, 'orphanLearnedTables');
checkDnsPlan($orphans->invoke(null, $stats, []) === [$other => true] &&
    $orphans->invoke(null, $stats, [$other => true]) === [],
    'Cleanup only considers unreferenced learned tables absent from the current DNS plan.');

foreach (['192.0.2.1,-f', '192.0.2.1,::1', str_repeat('192.0.2.1,', 128) . '192.0.2.1'] as $badInput) {
    try {
        SmartRouting::testLearnedAddresses($table, $badInput);
        throw new RuntimeException('Untrusted PF membership input was accepted.');
    } catch (InvalidArgumentException) {
    }
}

echo "Protected routing DNS fixtures passed.\n";
