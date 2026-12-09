<?php

declare(strict_types=1);

use OPNsense\BlankVpn\Policy;
use OPNsense\BlankVpn\RoutingBackup;
use OPNsense\BlankVpn\SmartRouting;

$source = __DIR__ . '/../src/opnsense/mvc/app/library/OPNsense/BlankVpn/';
require $source . 'Policy.php';
require $source . 'DeviceIdentity.php';
require $source . 'ChinaRules.php';
require $source . 'YouTubeRules.php';
require $source . 'RepositoryRules.php';
require $source . 'AppleRules.php';
require $source . 'GoogleRules.php';
require $source . 'NetflixRules.php';
require $source . 'SmartRouting.php';
require $source . 'RouteGroups.php';
require $source . 'RoutingBackup.php';

function check(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

function expectFail(callable $work, string $expected): void
{
    try {
        $work();
    } catch (DomainException $error) {
        check(str_contains($error->getMessage(), $expected), 'Unexpected validation failure: ' . $error->getMessage());
        return;
    }
    throw new RuntimeException('Expected validation failure: ' . $expected);
}

$key = str_repeat('a', 64);
$exit = '169d069e-d9c0-4224-9c62-45b789ad7fa1';
$assignment = 'f2804e4a-588f-45ae-844d-2833498069ce';
$service = '9511230c-1e2e-4fc5-8a44-6053d61a3a1f';
$policy = [
    'settings' => [
        'enabled' => '1', 'interfaces' => 'lan,opt2', 'coverage' => 'device',
        'networkMode' => 'disabled', 'networkProfile' => '', 'networkBackupProfile' => '', 'networkKillSwitch' => '',
        'defaultMode' => 'disabled', 'defaultProfile' => '', 'defaultBackupProfile' => '', 'defaultKillSwitch' => '0',
        'strictInterfaces' => 'opt2', 'smartInterfaces' => 'lan', 'smartAssignedOnly' => '0',
        'tailscaleInterfaces' => '', 'localNetworks' => '192.168.2.0/24',
        'devicePins' => '["lan/02:00:00:00:00:11"]',
    ],
    'mullvadCatalog' => ['worldwide' => '0', 'countries' => 'CA', 'cities' => 'ca-yyz'],
    'interfaces' => ['lan' => str_repeat('b', 64), 'opt2' => str_repeat('c', 64)],
    'assignments' => [[
        'id' => $assignment, 'ip' => '192.168.2.100', 'interface' => 'lan', 'mac' => '02:00:00:00:00:11',
        'alternateMac' => '',
        'ipv6' => '', 'paused' => '0', 'kind' => 'lan', 'mode' => 'full', 'label' => 'Office iPad',
        'profile' => $exit, 'backup' => '', 'killSwitch' => '', 'torrentMode' => '0', 'failure' => 'block',
        'onDemand' => '0', 'bindMac' => '1', 'networkBypass' => '1', 'networkBypassIpv6' => '',
    ]],
    'services' => [['id' => $service, 'name' => 'Country suffix', 'domains' => ['.cn'], 'profile' => $exit]],
    'groups' => [],
    'routes' => [$exit => str_repeat('d', 64)],
];

$backup = RoutingBackup::envelope($policy, $key);
$json = json_encode($backup, JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT);
check(RoutingBackup::decode($json, $key) === $policy, 'Routing settings must round-trip across JSON.');
$torrent = $policy;
$torrent['assignments'][0]['killSwitch'] = '1';
$torrent['assignments'][0]['torrentMode'] = '1';
check(RoutingBackup::decode(json_encode(RoutingBackup::envelope($torrent, $key), JSON_THROW_ON_ERROR), $key)
    === $torrent, 'Torrent Mode must survive a signed routing backup.');
$withDefault = $policy;
$withDefault['settings']['defaultMode'] = 'full';
$withDefault['settings']['defaultProfile'] = $exit;
$withDefault['settings']['defaultKillSwitch'] = '1';
check(RoutingBackup::decode(json_encode(RoutingBackup::envelope($withDefault, $key), JSON_THROW_ON_ERROR), $key)
    === $withDefault, 'Default Connection and its Kill Switch must survive a signed routing backup.');
$withMultiDefault = $policy;
$withMultiDefault['settings']['defaultMode'] = 'multi';
check(RoutingBackup::decode(json_encode(RoutingBackup::envelope($withMultiDefault, $key), JSON_THROW_ON_ERROR), $key)
    === $withMultiDefault, 'Multi-Path Default Connection must survive a signed routing backup.');
$withManagedEdits = $policy;
$withManagedEdits['services'][] = [
    'id' => \OPNsense\BlankVpn\YouTubeRules::ID, 'name' => \OPNsense\BlankVpn\YouTubeRules::NAME,
    'domains' => [\OPNsense\BlankVpn\YouTubeRules::MARKER], 'profile' => '',
    'include' => ['extra.example.com'], 'exclude' => ['youtube.com']
];
check(RoutingBackup::decode(json_encode(RoutingBackup::envelope($withManagedEdits, $key), JSON_THROW_ON_ERROR), $key)
    === $withManagedEdits, 'Built-in list additions and exclusions must survive a signed routing backup.');
check($backup['assignments'][0]['onDemand'] === '0' && $backup['assignments'][0]['bindMac'] === '1' &&
    $backup['assignments'][0]['networkBypass'] === '1' && $backup['assignments'][0]['alternateMac'] === '',
    'New policy controls must retain their original values.');
// Both MAC addresses must survive a signed backup without splitting the device rule.
$nas = $policy;
$nas['assignments'][0]['alternateMac'] = '02:00:00:00:00:12';
check(RoutingBackup::decode(json_encode(RoutingBackup::envelope($nas, $key), JSON_THROW_ON_ERROR), $key) === $nas,
    'A paired NAS identity, custom label, and pinned order must round-trip in a signed routing backup.');
$invalidNas = $nas;
$invalidNas['assignments'][0]['alternateMac'] = $invalidNas['assignments'][0]['mac'];
expectFail(fn () => RoutingBackup::envelope($invalidNas, $key), 'invalid device rule');
check(!str_contains($json, $key) && !isset($backup['ownership']), 'The backup must not expose local authentication material.');
expectFail(fn () => RoutingBackup::decode($json, str_repeat('e', 64)), 'original Blank VPN & Proxy installation');
expectFail(fn () => RoutingBackup::decode(substr($json, 0, -1), $key), 'not valid');
expectFail(fn () => RoutingBackup::decode(str_repeat('x', RoutingBackup::MAX_BYTES + 1), $key), 'up to 64 MiB');
expectFail(fn () => RoutingBackup::decode(str_replace('Office iPad', 'Different device', $json), $key), 'has changed');

$corrupt = $policy;
$corrupt['settings']['hostname'] = 'unapproved.home.arpa';
expectFail(fn () => RoutingBackup::envelope($corrupt, $key), 'unsupported fields');
$corrupt = $policy;
$corrupt['settings']['devicePins'] = '["../wrong-device"]';
expectFail(fn () => RoutingBackup::envelope($corrupt, $key), 'invalid pinned devices');
$corrupt = $policy;
$corrupt['assignments'][0]['privateKey'] = 'unapproved';
expectFail(fn () => RoutingBackup::envelope($corrupt, $key), 'unsupported fields');
$corrupt = $policy;
$corrupt['assignments'][0]['networkBypassIpv6'] = '2001:db8::40';
expectFail(fn () => RoutingBackup::envelope($corrupt, $key), 'invalid device rule');
$corrupt = $policy;
$corrupt['assignments'][] = ['id' => '9cc929a4-8905-414f-94c3-68f5d49cdef1'] + $policy['assignments'][0];
expectFail(fn () => RoutingBackup::envelope($corrupt, $key), 'duplicate devices');
$corrupt = $policy;
$corrupt['routes'] = [];
expectFail(fn () => RoutingBackup::envelope($corrupt, $key), 'valid references');
$corrupt = $policy;
$corrupt['interfaces'] = ['opt2' => str_repeat('c', 64)];
expectFail(fn () => RoutingBackup::envelope($corrupt, $key), 'valid references');
$corrupt = $policy;
$corrupt['services'][0]['domains'] = ['192.168.2.1/97'];
expectFail(fn () => RoutingBackup::envelope($corrupt, $key), 'CIDR');
$mixed = $policy;
$mixed['services'][0]['domains'] = ['.cn', '203.0.113.42/32', '198.51.100.0/24', '2001:db8::/32'];
check(RoutingBackup::decode(json_encode(RoutingBackup::envelope($mixed, $key)), $key) === $mixed,
    'Mixed routing lists should retain exact address prefixes and DNS suffixes.');
$large = $policy;
$large['services'][0]['domains'] = array_map(static fn (int $n): string => 'site' . $n . '.example.net', range(1, 10000));
check(RoutingBackup::decode(json_encode(RoutingBackup::envelope($large, $key), JSON_THROW_ON_ERROR), $key) === $large,
    'A large custom list must survive signed backup export and validation.');

$legacy = $policy;
unset($legacy['settings']['devicePins'], $legacy['settings']['defaultMode'],
    $legacy['settings']['defaultProfile'], $legacy['settings']['defaultBackupProfile'],
    $legacy['settings']['defaultKillSwitch']);
unset($legacy['assignments'][0]['networkBypass'], $legacy['assignments'][0]['networkBypassIpv6'],
    $legacy['assignments'][0]['alternateMac'], $legacy['assignments'][0]['torrentMode']);
$legacyBackup = array_intersect_key($backup, array_flip(['format', 'version', 'router', 'integrity'])) + $legacy;
$legacyBackup['integrity'] = hash_hmac('sha256', json_encode([$legacy, $legacyBackup['version']], JSON_THROW_ON_ERROR), $key);
$migrated = RoutingBackup::decode(json_encode($legacyBackup, JSON_THROW_ON_ERROR), $key);
check($migrated['assignments'][0]['networkBypass'] === '0' && $migrated['assignments'][0]['networkBypassIpv6'] === '' &&
    $migrated['assignments'][0]['alternateMac'] === '' && $migrated['settings']['devicePins'] === '' &&
    $migrated['settings']['defaultMode'] === 'disabled',
    'Existing signed routing backups load without a Bypass exception.');
unset($legacy['assignments'][0]['onDemand'], $legacy['assignments'][0]['bindMac']);
$result = RoutingBackup::envelope($legacy, $key)['assignments'][0];
check($result['onDemand'] === '1' && $result['bindMac'] === '0', 'Legacy policies must receive the model defaults.');
check(Policy::mode($result) === 'full' && SmartRouting::domains(implode(',', ['.cn'])) === ['.cn'],
    'Backup validation must match native route and domain normalization.');

$combined = $policy;
$combined['assignments'][0] = array_replace($combined['assignments'][0], ['mode' => 'full_multi', 'killSwitch' => '1']);
check(RoutingBackup::decode(json_encode(RoutingBackup::envelope($combined, $key)), $key) === $combined,
    'A combined per-device policy round-trips.');
$combined['settings'] = array_replace($combined['settings'], [
    'coverage' => 'network', 'networkMode' => 'full_multi', 'networkProfile' => $exit, 'networkKillSwitch' => '1',
    'networkBackupProfile' => '',
]);
check(RoutingBackup::decode(json_encode(RoutingBackup::envelope($combined, $key)), $key) === $combined,
    'A combined Whole-Network policy retains its base server.');
$combined['assignments'][0]['failure'] = 'wan';
expectFail(fn () => RoutingBackup::envelope($combined, $key), 'invalid device rule');
$combined['assignments'][0]['killSwitch'] = '0';
check(RoutingBackup::decode(json_encode(RoutingBackup::envelope($combined, $key)), $key) === $combined,
    'A combined device with Kill Switch off retains its direct fallback after restore.');
$combined['assignments'][0]['failure'] = 'block';
expectFail(fn () => RoutingBackup::envelope($combined, $key), 'invalid device rule');

$scoped = $policy;
$scoped['settings'] += [
    'tailnetEnabled' => '1', 'tailnetCoverage' => 'network', 'tailnetNetworkMode' => 'full_multi',
    'tailnetNetworkProfile' => $exit, 'tailnetNetworkBackupProfile' => '', 'tailnetNetworkKillSwitch' => '1'
];
$scoped['services'][0]['scope'] = 'local';
$scoped['services'][] = [
    'id' => '829481c4-bbbb-46d2-b907-728d40b50d1d', 'scope' => 'tailscale',
    'name' => 'Tailnet suffix', 'domains' => ['.cn'], 'profile' => $exit
];
expectFail(fn () => RoutingBackup::envelope($scoped, $key), 'overlaps');
$scoped['services'][1]['domains'] = ['.jp'];
check(RoutingBackup::decode(json_encode(RoutingBackup::envelope($scoped, $key)), $key) === $scoped,
    'Legacy scope fields remain readable when their lists do not overlap globally.');

$backupExit = '03c2dbd2-bb7b-4672-91b4-7f1b68b3a15c';
$groupId = 'group-3f785570-f1fc-4212-918f-4747deadbeef';
$groupPolicy = $policy;
$groupPolicy['settings'] = array_replace($groupPolicy['settings'], [
    'enabled' => '1', 'coverage' => 'network', 'networkMode' => 'full', 'networkProfile' => $groupId,
]);
$groupPolicy['groups'] = [['id' => $groupId, 'name' => 'USA', 'members' => [$exit, $backupExit]]];
$groupPolicy['routes'][$backupExit] = str_repeat('e', 64);
$roundTrip = RoutingBackup::decode(json_encode(RoutingBackup::envelope($groupPolicy, $key)), $key);
$expectedGroupRoutes = $groupPolicy['routes'];
ksort($expectedGroupRoutes);
check($roundTrip['groups'] === $groupPolicy['groups'] && $roundTrip['routes'] === $expectedGroupRoutes &&
    $roundTrip['settings']['networkProfile'] === $groupId,
    'Ordered failover groups and their member route signatures survive backup and restore.');

echo "Routing backup fixtures passed.\n";
