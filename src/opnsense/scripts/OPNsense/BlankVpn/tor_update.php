#!/usr/local/bin/php
<?php

declare(strict_types=1);

use OPNsense\BlankVpn\PackageUpdate;
use OPNsense\BlankVpn\TorUpdate;

require_once '/usr/local/opnsense/mvc/app/library/OPNsense/BlankVpn/Policy.php';
require_once '/usr/local/opnsense/mvc/app/library/OPNsense/BlankVpn/ProxyCores.php';
require_once '/usr/local/opnsense/mvc/app/library/OPNsense/BlankVpn/PackageUpdate.php';
require_once '/usr/local/opnsense/mvc/app/library/OPNsense/BlankVpn/TorUpdate.php';

if (!PackageUpdate::runningAsRoot()) {
    exit(77);
}
umask(0077);
$action = $argv[1] ?? '';
try {
    $result = match ($action) {
        'status' => TorUpdate::status(),
        'check' => TorUpdate::check(),
        'apply' => TorUpdate::enqueue(),
        'install' => TorUpdate::install((string)($argv[2] ?? '')),
        default => throw new DomainException('Unknown Tor update operation.'),
    };
    if ($action !== 'install') {
        echo json_encode(['ok' => true] + $result, JSON_THROW_ON_ERROR) . PHP_EOL;
    }
} catch (DomainException | RuntimeException $error) {
    if ($action === 'install') {
        syslog(LOG_ERR, 'Blank VPN Tor update: ' . $error->getMessage());
        exit(1);
    }
    echo json_encode(['ok' => false, 'error' => $error->getMessage()], JSON_THROW_ON_ERROR) . PHP_EOL;
} catch (Throwable $error) {
    syslog(LOG_ERR, 'Blank VPN Tor update failed: ' . $error::class);
    if ($action === 'install') {
        exit(1);
    }
    echo json_encode(['ok' => false, 'error' => 'The Tor update could not be verified.'], JSON_THROW_ON_ERROR) . PHP_EOL;
}
