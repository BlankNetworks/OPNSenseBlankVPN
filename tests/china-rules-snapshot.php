<?php

declare(strict_types=1);

use OPNsense\BlankVpn\ChinaRules;

require_once dirname(__DIR__) . '/src/opnsense/mvc/app/library/OPNsense/BlankVpn/Policy.php';
require_once dirname(__DIR__) . '/src/opnsense/mvc/app/library/OPNsense/BlankVpn/ChinaRules.php';

$method = new ReflectionMethod(ChinaRules::class, 'validateSnapshotData');
$method->setAccessible(true);
$data = [
    'domains' => ['example.cn'],
    'networks' => ['1.0.0.0/24', '2001:4860::/32'],
    'unsupportedGeoRules' => ['full:example.cn'],
];
$manifest = ['domains' => 1, 'ipv4' => 1, 'ipv6' => 1, 'unsupportedGeoRules' => 1];
$method->invoke(null, $data, $manifest);

$appleFilter = new ReflectionMethod(ChinaRules::class, 'isGenericAppleDomain');
$appleFilter->setAccessible(true);
foreach ([
    'appldnld.g.aaplimg.com', 'cdn-cn1.apple-mapkit.com', 'adcdownload.apple.com',
    'app-site-association.cdn-apple.com', 'a1.mzstatic.com',
    'adcdownload.apple.com.akadns.net',
] as $name) {
    if ($appleFilter->invoke(null, $name) !== true) {
        throw new RuntimeException('Generic Apple domain was not excluded: ' . $name);
    }
}
foreach (['apple.cn', 'www.apple.cn', 'example.cn', 'china-applefix.com'] as $name) {
    if ($appleFilter->invoke(null, $name) !== false) {
        throw new RuntimeException('China domain was excluded: ' . $name);
    }
}

$artifact = (string)file_get_contents(dirname(__DIR__) . '/data/china-rules/current.json.gz');
$json = gzdecode($artifact);
$snapshot = is_string($json) ? json_decode($json, true, 8) : null;
$publishedManifest = json_decode((string)file_get_contents(dirname(__DIR__) . '/data/china-rules/manifest.json'), true, 8);
if (!is_array($snapshot)) {
    throw new RuntimeException('The published China Rules snapshot could not be read.');
}
if (!is_array($publishedManifest) || hash('sha256', $artifact) !== $publishedManifest['artifactSha256'] ||
    hash('sha256', $json) !== $publishedManifest['sha256']) {
    throw new RuntimeException('The published China Rules checksums do not match.');
}
$method->invoke(null, $snapshot, $publishedManifest);
foreach ($snapshot['domains'] as $name) {
    if ($appleFilter->invoke(null, $name)) {
        throw new RuntimeException('The published China Rules snapshot includes a generic Apple domain: ' . $name);
    }
}
foreach (['apple.cn', 'apple.com.cn', 'icloud.com.cn'] as $name) {
    if (!in_array($name, $snapshot['domains'], true)) {
        throw new RuntimeException('The China Rules snapshot is missing the China Apple domain: ' . $name);
    }
}
foreach ($snapshot['unsupportedGeoRules'] as $rule) {
    if (str_starts_with($rule, 'full:') && $appleFilter->invoke(null, substr($rule, 5))) {
        throw new RuntimeException('The published China Rules snapshot includes a generic Apple exact match: ' . $rule);
    }
}

$invalid = $data;
$invalid['networks'][0] = '1.0.0.1/24';
try {
    $method->invoke(null, $invalid, $manifest);
    throw new RuntimeException('Invalid noncanonical network was accepted.');
} catch (ReflectionException $error) {
    throw $error;
} catch (Throwable $error) {
    if ($error instanceof RuntimeException && $error->getMessage() === 'Invalid noncanonical network was accepted.') {
        throw $error;
    }
}

$invalid = $data;
$invalid['domains'][0] = '*.example.cn';
try {
    $method->invoke(null, $invalid, $manifest);
    throw new RuntimeException('Invalid wildcard domain was accepted.');
} catch (ReflectionException $error) {
    throw $error;
} catch (Throwable $error) {
    if ($error instanceof RuntimeException && $error->getMessage() === 'Invalid wildcard domain was accepted.') {
        throw $error;
    }
}

echo "China Rules snapshot validation passed.\n";
