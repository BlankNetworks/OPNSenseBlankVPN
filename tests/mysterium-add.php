<?php

declare(strict_types=1);

namespace OPNsense\Base;

class ApiControllerBase
{
}

namespace OPNsense\BlankVpn;

use OPNsense\BlankVpn\Api\ServiceController;

require __DIR__ . '/../src/opnsense/mvc/app/controllers/OPNsense/BlankVpn/Api/ServiceController.php';

function checkAdd(bool $ok, string $message): void
{
    if (!$ok) {
        throw new \RuntimeException($message);
    }
}

final class Trial
{
    public const LOCATION = ['id' => 'residential-jp', 'countryCode' => 'JP', 'ipType' => 'residential',
        'region' => '', 'name' => 'Japan'];
    public static array $events;
    public static ?bool $pre;
    public static ?bool $post;
    public static bool $cores;
    public static ?string $saved;

    public static function probe(string $stage, ?bool $reachable): array
    {
        self::$events[] = $stage;
        return ['reachable' => $reachable, 'detail' => $reachable ? null : 'Unavailable',
            'milliseconds' => $reachable ? ($stage === 'pre' ? 31 : 54) : null];
    }
}

final class MystVpn
{
    public function provision(string $country, string $type, string $region, string $dns): array
    {
        checkAdd([$country, $type, $region, $dns] === ['JP', 'residential', '', '9.9.9.9'], 'Wrong trial target.');
        Trial::$events[] = 'provision';
        return ['provisionReceipt' => 'trial-receipt', 'dns' => [$dns], 'ipv4' => '1.1.1.1',
            'publicKey' => 'peer', 'identityPublicKey' => 'client', 'address' => '10.0.0.2/32'];
    }

    public function cancelProvision(string $receipt): void
    {
        checkAdd($receipt === 'trial-receipt', 'Wrong cancellation receipt.');
        Trial::$events[] = 'cancel';
    }

    public function completeProvision(string $receipt): void
    {
        checkAdd($receipt === 'trial-receipt', 'Wrong completion receipt.');
        Trial::$events[] = 'complete';
    }
}

final class SmartRouting
{
    public static function canResolve(array $config): bool
    {
        return $config['dns'] === ['9.9.9.9'];
    }
}

final class VpnProviders
{
    public static function mysteriumProxyNode(array $config, string $id, string $name): array
    {
        checkAdd($id === Trial::LOCATION['id'] && $name === 'Japan', 'Incorrect node location.');
        return ['id' => 'candidate', 'config' => $config];
    }
}

final class ProxyRuntime
{
    public static function capabilities(): array
    {
        return ['mihomo' => Trial::$cores, 'tun2socks' => Trial::$cores];
    }

    public static function testMysteriumCandidate(array $node): array
    {
        checkAdd($node['id'] === 'candidate' && Trial::$saved !== 'candidate', 'Expected an unsaved candidate.');
        return Trial::probe('pre', Trial::$pre);
    }

    public static function testNode(string $id): array
    {
        checkAdd($id === 'candidate' && Trial::$saved === $id, 'Post-test must read the saved candidate.');
        return Trial::probe('post', Trial::$post);
    }
}

final class ProxyCatalog
{
    public static function saveManagedMysterium(array $node): array
    {
        Trial::$events[] = 'save';
        Trial::$saved ??= $node['id'];
        return ['id' => Trial::$saved];
    }

    public static function removeManagedMysterium(string $id): void
    {
        checkAdd($id === 'candidate' && Trial::$saved === $id, 'Removal must be confined to the new candidate.');
        Trial::$events[] = 'remove';
        Trial::$saved = null;
    }
}

// Minimal native profile model and apply boundary. No system configuration is written.
final class BlankVpn
{
    public object $profiles;
    public ?object $node = null;

    public function __construct()
    {
        $this->profiles = (object)['profile' => $this];
    }

    public function add(): object
    {
        return $this->node = new class extends \stdClass {
            public function getAttribute(string $name): string
            {
                return 'native-id';
            }
        };
    }
}

final class Policy
{
    public const PROBE_TARGETS = ['1.1.1.1' => []];
    public static function settings(BlankVpn $model): array { return []; }
    public static function localNetworks(array $settings): array { return []; }

    public static function routes(BlankVpn $model): array
    {
        return $model->node === null ? [] : ['native-id' => json_decode($model->node->ownership, true)];
    }
}

final class Resolver
{
    public static function freePort(array $routes): int { return 46660; }
}

final class Firewall
{
    public static function loadedRules(): array { return []; }
    public static function loadedNat(): string { return ''; }
    public static function probePathsInstalled(array $route, array $loaded, string $nat): array
    {
        return array_keys(Policy::PROBE_TARGETS);
    }
}

final class WireGuard
{
    public static function preflight(string $address): void
    {
        checkAdd($address === '1.1.1.1', 'Wrong endpoint preflight.');
    }

    public static function create(string $id, array $identity, array $relay): array
    {
        checkAdd($identity['publicKey'] === 'client' && $relay['publicKey'] === 'peer', 'WireGuard keys mixed up.');
        return ['id' => $id];
    }

    public static function check(array $route): array { return ['ok' => true]; }

    public static function probe(array $route, array $targets): array
    {
        checkAdd($route['provider'] === 'mysterium' && $route['providerLocation'] === Trial::LOCATION['id'] &&
            $targets === array_keys(Policy::PROBE_TARGETS), 'Native verification must use the saved protected route.');
        return Trial::probe('native-test', Trial::$post);
    }
}

final class Operations
{
    public static function change(callable $edit, ?callable $verify = null): array
    {
        $model = new BlankVpn();
        $result = $edit($model);
        checkAdd($result['reload'] && $verify !== null, 'Native Mysterium must verify inside the apply transaction.');
        Trial::$events[] = 'apply';
        try {
            $result['postTest'] = $verify($model, $result);
            return $result;
        } catch (\Throwable $failure) {
            Trial::$events[] = 'rollback';
            throw $failure;
        }
    }
}

function tryAdd(?bool $pre = true, ?bool $post = true, bool $isolated = true, bool $cores = true,
    bool $duplicate = false, ?string $error = null): array
{
    Trial::$pre = $pre;
    Trial::$post = $post;
    Trial::$cores = $cores;
    Trial::$saved = $duplicate ? 'existing' : null;
    Trial::$events = [];
    $add = new \ReflectionMethod(ServiceController::class, 'addTestedMystExit');
    try {
        $result = $add->invoke(new ServiceController(), new MystVpn(), Trial::LOCATION, 'Japan', '9.9.9.9', $isolated);
    } catch (\DomainException $failure) {
        checkAdd($error !== null && str_contains($failure->getMessage(), $error), $failure->getMessage());
        return [];
    }
    checkAdd($error === null, 'Expected an error: ' . $error);
    checkAdd(!str_contains(json_encode($result, JSON_THROW_ON_ERROR), 'trial-receipt'), 'Exposed setup receipt.');
    return $result;
}

foreach ([false, null] as $failed) {
    tryAdd(pre: $failed, error: 'before saving');
    checkAdd(Trial::$events === ['provision', 'pre', 'cancel'] && Trial::$saved === null,
        'A failed or unstable candidate must be canceled without saving.');
    tryAdd(post: $failed, error: 'after saving');
    checkAdd(Trial::$events === ['provision', 'pre', 'save', 'post', 'remove', 'cancel'] && Trial::$saved === null,
        'A failed or unstable saved test must remove the candidate and cancel its session.');
}
tryAdd(duplicate: true, error: 'already saved');
checkAdd(Trial::$events === ['provision', 'pre', 'save', 'cancel'] && Trial::$saved === 'existing',
    'A duplicate must retain the original node and release only the trial.');
$proxy = tryAdd();
checkAdd(Trial::$events === ['provision', 'pre', 'save', 'post', 'complete'] && Trial::$saved === 'candidate' &&
    $proxy['profile'] === 'proxy-candidate' && $proxy['preTest']['milliseconds'] === 31 &&
    $proxy['postTest']['milliseconds'] === 54, 'Proxy success must report both independent results.');

$native = tryAdd(isolated: false);
checkAdd(Trial::$events === ['provision', 'pre', 'apply', 'native-test', 'complete'] &&
    $native['profile'] === 'native-id' && $native['preTest']['milliseconds'] === 31 &&
    $native['postTest']['milliseconds'] === 54, 'Native success must verify the applied profile.');
tryAdd(post: false, isolated: false, error: 'after saving');
checkAdd(Trial::$events === ['provision', 'pre', 'apply', 'native-test', 'rollback', 'cancel'],
    'A failed native test must trigger rollback before canceling the trial.');
$nativeOnly = tryAdd(isolated: false, cores: false);
checkAdd(Trial::$events === ['provision', 'apply', 'native-test', 'complete'] &&
    array_key_exists('preTest', $nativeOnly) && $nativeOnly['preTest'] === null &&
    $nativeOnly['postTest']['reachable'] === true && !empty($nativeOnly['warning']),
    'Without optional proxy cores, verify the native route and report the missing pre-test.');

echo "Mysterium add and rollback fixtures passed.\n";
