<?php

declare(strict_types=1);

use OPNsense\BlankVpn\AppleRules;
use OPNsense\BlankVpn\GoogleRules;
use OPNsense\BlankVpn\SmartRouting;

$source = __DIR__ . '/../src/opnsense/mvc/app/library/OPNsense/BlankVpn/';
foreach (['Policy', 'RepositoryRules', 'AppleRules', 'GoogleRules', 'SmartRouting'] as $class) {
    require $source . $class . '.php';
}

foreach (['apple' => AppleRules::destinations(), 'google' => GoogleRules::destinations()] as $kind => $bundled) {
    $directory = __DIR__ . '/../data/' . $kind . '-rules/';
    $text = file_get_contents($directory . 'rules.txt');
    $manifest = json_decode(file_get_contents($directory . 'manifest.json'), true, 8, JSON_THROW_ON_ERROR);
    $entries = SmartRouting::destinations($text);
    $counts = ['domains' => 0, 'ipv4' => 0, 'ipv6' => 0];
    foreach ($entries as $entry) {
        $counts[str_contains($entry, '/') ? (str_contains($entry, ':') ? 'ipv6' : 'ipv4') : 'domains']++;
    }
    if ($entries !== explode("\n", rtrim($text, "\n")) || $entries !== $bundled ||
        $manifest['kind'] !== $kind || $manifest['format'] !== 1 ||
        $manifest['bytes'] !== strlen($text) || $manifest['entries'] !== count($entries) ||
        !hash_equals($manifest['sha256'], hash('sha256', $text)) ||
        $counts !== array_intersect_key($manifest, $counts)) {
        throw new RuntimeException('The repository ' . $kind . ' list does not match its manifest or bundled base.');
    }
}

echo "Apple and Google repository base lists and manifests verified.\n";
