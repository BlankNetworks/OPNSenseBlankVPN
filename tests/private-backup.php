<?php

declare(strict_types=1);

namespace OPNsense\BlankVpn {
    final class Policy
    {
        public static string $directory;

        public static function stateDirectory(): string
        {
            return self::$directory;
        }

        public static function writeState(string $name, string $contents): string
        {
            $path = self::$directory . '/' . $name;
            $temp = tempnam(self::$directory, '.backup-test-');
            chmod($temp, 0600);
            file_put_contents($temp, $contents);
            rename($temp, $path);
            return $path;
        }
    }

    final class BlankVpn
    {
        public object $proxyRoutes;

        public function __construct()
        {
            $this->proxyRoutes = (object)['route' => new class {
                public function iterateItems(): array { return []; }
            }];
        }
    }

    final class ProxyCatalog
    {
        public static function read(): array
        {
            $data = json_decode(file_get_contents(Policy::$directory . '/proxy-catalog.json'), true);
            if (!is_array($data['nodes'] ?? null) || !is_array($data['feeds'] ?? null)) {
                throw new \RuntimeException('Invalid proxy catalog.');
            }
            return $data;
        }
    }
}

namespace {
    use OPNsense\BlankVpn\Policy;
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

    Policy::$directory = sys_get_temp_dir() . '/blankvpn-private-backup-' . bin2hex(random_bytes(6));
    if (!mkdir(Policy::$directory, 0700)) throw new RuntimeException('Could not make private backup fixture directory.');
    try {
        foreach ($files as $name => $contents) Policy::writeState($name, $contents);
        $download = json_encode(PrivateBackup::export($password), JSON_THROW_ON_ERROR);
        Policy::writeState('proxy-catalog.json', '{"nodes":[],"feeds":[]}');
        Policy::writeState('mullvad-login-' . str_repeat('a', 64) . '.json', '{"account":"0000000000000000"}');
        privateFails(fn () => PrivateBackup::restore($download, 'another long passphrase'), 'password is incorrect');
        checkPrivate(file_get_contents(Policy::$directory . '/proxy-catalog.json') === '{"nodes":[],"feeds":[]}',
            'A wrong password must not change saved proxy data.');
        $result = PrivateBackup::restore($download, $password);
        foreach ($files as $name => $contents) {
            $path = Policy::$directory . '/' . $name;
            checkPrivate(file_get_contents($path) === $contents && (fileperms($path) & 0077) === 0,
                'Restored private files must retain content and restricted permissions.');
        }
        checkPrivate($result['files'] === 3 && $result['proxyServers'] === 1,
            'The restore result must report saved private data.');
    } finally {
        foreach (glob(Policy::$directory . '/*') ?: [] as $path) unlink($path);
        rmdir(Policy::$directory);
    }

    echo "Encrypted private backup fixtures passed.\n";
}
