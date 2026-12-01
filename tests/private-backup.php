<?php

declare(strict_types=1);

use OPNsense\BlankVpn\PrivateBackup;

require __DIR__ . '/../src/opnsense/mvc/app/library/OPNsense/BlankVpn/PrivateBackup.php';

function checkPrivate(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
}

function privateFails(callable $action, string $message): void
{
    try {
        $action();
    } catch (DomainException $error) {
        checkPrivate(str_contains($error->getMessage(), $message), 'Wrong private backup error.');
        return;
    }
    throw new RuntimeException('Private backup should reject invalid input.');
}

$password = 'strong fixture passphrase';
$files = [
    'proxy-catalog.json' => json_encode(['nodes' => ['server' => ['name' => 'My proxy',
        'password' => 'private proxy password']], 'feeds' => []], JSON_THROW_ON_ERROR),
    'mullvad-login-' . str_repeat('a', 64) . '.json' => '{"account":"1234567890123456"}',
    'mysterium-' . str_repeat('b', 64) . '.json' => '{"version":1,"tokens":{"refreshToken":"private token"}}',
];
$sealed = PrivateBackup::seal($files, $password);
$json = json_encode($sealed, JSON_THROW_ON_ERROR);
checkPrivate(PrivateBackup::open($json, $password) === $files &&
    PrivateBackup::preview($json, $password) === ['files' => 3, 'proxyServers' => 1, 'savedLogins' => 2],
    'Saved proxy servers and login files must survive encryption.');
checkPrivate(!str_contains($json, 'private proxy password') && !str_contains($json, 'private token'),
    'The downloaded file must not expose saved credentials.');
privateFails(fn () => PrivateBackup::open($json, 'another long passphrase'), 'password is incorrect');
$altered = $sealed;
$altered['tag'] = base64_encode(random_bytes(16));
privateFails(fn () => PrivateBackup::open(json_encode($altered, JSON_THROW_ON_ERROR), $password), 'was changed');
privateFails(fn () => PrivateBackup::seal(['../proxy-catalog.json' => '{}'], $password), 'unsupported file');
privateFails(fn () => PrivateBackup::seal(['proxy-catalog.json' => '{}'], $password), 'invalid proxy catalog');
privateFails(fn () => PrivateBackup::seal($files, 'short'), '16 to 256');

echo "Encrypted private backup fixtures passed.\n";
