<?php

declare(strict_types=1);

require __DIR__ . '/../src/opnsense/mvc/app/library/OPNsense/BlankVpn/TorUpdate.php';

use OPNsense\BlankVpn\TorUpdate;

function checkTorPlan(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

$single = "The following 1 package(s) will be affected (of 0 checked):\n\n" .
    "Installed packages to be UPGRADED:\n\ttor: 0.4.9.17 -> 0.4.9.18 [OPNsense]\n\n" .
    "Number of packages to be upgraded: 1\n";
$both = "The following 2 package(s) will be affected (of 0 checked):\n\n" .
    "Installed packages to be UPGRADED:\n\tos-tor: 1.10 -> 1.11 [OPNsense]\n" .
    "\ttor: 0.4.9.17 -> 0.4.9.18 [OPNsense]\n\nNumber of packages to be upgraded: 2\n";
checkTorPlan(TorUpdate::safePlan('Your packages are up to date.') === [], 'Current Tor packages need no update.');
checkTorPlan(TorUpdate::safePlan($single) === ['tor'] &&
    TorUpdate::safePlan($both) === ['os-tor', 'tor'], 'Only the Tor plugin and daemon can update here.');
foreach ([str_replace('1 package(s)', '2 package(s)', $single),
    $both . "New packages to be INSTALLED:\n\tother: 1 [OPNsense]\n",
    str_replace("\ttor:", "\tother:", $single)] as $unsafe) {
    try {
        TorUpdate::safePlan($unsafe);
        throw new RuntimeException('An unsafe Tor package plan was accepted.');
    } catch (DomainException) {
        // Expected: unrelated package transactions use the native firmware updater.
    }
}
echo "Tor package plan checks passed.\n";
