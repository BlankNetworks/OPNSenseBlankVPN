<?php

declare(strict_types=1);

namespace OPNsense\Firewall {
    final class Plugin
    {
        public array $sourceNat = [];
        public array $destinationNat = [];

        public function registerSNatRule(int $priority, array $rule): void
        {
            $this->sourceNat[] = [$priority, $rule];
        }

        public function registerForwardRule(int $priority, array $rule): void
        {
            $this->destinationNat[] = [$priority, $rule];
        }
    }
}

namespace {
    require __DIR__ . '/../src/opnsense/mvc/app/library/OPNsense/BlankVpn/Firewall.php';

    $plugin = new \OPNsense\Firewall\Plugin();
    $source = new \ReflectionMethod(\OPNsense\BlankVpn\Firewall::class, 'registerSourceNatRule');
    $destination = new \ReflectionMethod(\OPNsense\BlankVpn\Firewall::class, 'registerDestinationNatRule');
    $source->invoke(null, $plugin, 40, ['nonat' => true]);
    $destination->invoke(null, $plugin, 55, ['target' => '127.0.0.1']);
    if ($plugin->sourceNat !== [[40, ['nonat' => true]]] ||
        $plugin->destinationNat !== [[55, ['target' => '127.0.0.1']]]) {
        throw new \RuntimeException('Older OPNsense NAT registration methods were not used.');
    }
    require __DIR__ . '/../src/opnsense/mvc/app/library/OPNsense/BlankVpn/PackageUpdate.php';
    $platforms = (new \ReflectionClass(\OPNsense\BlankVpn\PackageUpdate::class))->getConstant('PLATFORMS');
    $expected = [
        '25.7' => ['14', 'php83-curl', 'python311'],
        '26.1' => ['14', 'php83-curl', 'python313'],
        '26.7' => ['15', 'php85-curl', 'python313'],
    ];
    foreach ($expected as $series => [$freebsd, $php, $python]) {
        $platform = $platforms[$series] ?? [];
        if (($platform['freebsd'] ?? null) !== $freebsd ||
            !isset($platform['dependencies'][$php], $platform['dependencies'][$python])) {
            throw new \RuntimeException("The signed update matrix is incomplete for $series.");
        }
    }
    echo "Older OPNsense firewall plugin NAT methods passed.\n";
}
