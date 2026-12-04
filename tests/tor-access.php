<?php

declare(strict_types=1);

require __DIR__ . '/../src/opnsense/mvc/app/library/OPNsense/BlankVpn/TorService.php';

use OPNsense\BlankVpn\TorService;

function checkTorAccess(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

$owned = ['TCP' => ['19050' => ['TCPForward' => '127.0.0.1:9050']]];
$other = ['TCP' => ['19050' => ['TCPForward' => '127.0.0.1:8080']]];
checkTorAccess(TorService::tailnetAccessPlan([], true, 9050) === 'on',
    'Enabling Tor creates the tailnet-only SOCKS forward.');
checkTorAccess(TorService::tailnetAccessPlan($owned, true, 9050) === 'none' &&
    TorService::tailnetAccessPlan($owned, false, 9050) === 'off',
    'An existing Tor forward is preserved while enabled and removed when disabled.');
checkTorAccess(TorService::tailnetAccessPlan($other, true, 9050) === 'conflict' &&
    TorService::tailnetAccessPlan($other, false, 9050) === 'none',
    'A different tailnet service is never replaced or removed.');
checkTorAccess(TorService::tailnetAccessPlan($owned + ['AllowFunnel' => ['19050' => true]], true, 9050) === 'public' &&
    TorService::tailnetAccessPlan($owned + ['AllowFunnel' => ['19050' => true]], false, 9050) === 'public',
    'A public Funnel forward must not be treated as private Tor access.');

echo "Tor network access plan checks passed.\n";
