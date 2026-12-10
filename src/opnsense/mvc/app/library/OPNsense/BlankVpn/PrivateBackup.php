<?php

declare(strict_types=1);

namespace OPNsense\BlankVpn;

use DomainException;
use JsonException;
use RuntimeException;

/** Password-protected export of durable private state kept outside config.xml. */
final class PrivateBackup
{
    public const MAX_BYTES = 33554432;
    private const FORMAT = 'blank-vpn-private-data';
    private const ITERATIONS = 600000;
    private const AAD = 'blank-vpn-private-data:v1';

    public static function export(string $password): array
    {
        $directory = Policy::stateDirectory();
        $files = [];
        foreach (glob($directory . '/*', GLOB_NOSORT) ?: [] as $path) {
            $name = basename($path);
            if (!self::allowedName($name)) {
                continue;
            }
            $files[$name] = self::readFile($path);
        }
        ksort($files);
        return self::seal($files, $password);
    }

    public static function preview(string $json, string $password): array
    {
        return self::summary(self::open($json, $password));
    }

    public static function restore(string $json, string $password): array
    {
        $files = self::open($json, $password);
        if (isset($files['proxy-catalog.json'])) {
            $catalog = json_decode($files['proxy-catalog.json'], true);
            foreach ((new BlankVpn())->proxyRoutes->route->iterateItems() as $route) {
                if (!isset($catalog['nodes'][(string)$route->node])) {
                    throw new DomainException('The encrypted proxy catalog does not contain a saved proxy route. Restore the matching OPNsense configuration first.');
                }
            }
        }
        $directory = Policy::stateDirectory();
        $previous = [];
        foreach ($files as $name => $contents) {
            $path = $directory . '/' . $name;
            $previous[$name] = file_exists($path) || is_link($path) ? self::readFile($path) : null;
        }
        $written = [];
        try {
            foreach ($files as $name => $contents) {
                Policy::writeState($name, $contents);
                $written[] = $name;
            }
            if (isset($files['proxy-catalog.json'])) {
                ProxyCatalog::read();
            }
        } catch (\Throwable $error) {
            try {
                foreach (array_reverse($written) as $name) {
                    if ($previous[$name] === null) {
                        if (!@unlink($directory . '/' . $name)) {
                            throw new RuntimeException('Could not remove a newly restored private file.');
                        }
                    } else {
                        Policy::writeState($name, $previous[$name]);
                    }
                }
            } catch (\Throwable) {
                throw new RuntimeException('Private data restore failed and rollback could not be verified. Inspect the router state before enabling routing.');
            }
            throw $error;
        }
        return ['message' => 'Private data restored. Review saved servers and sign-ins before enabling routing.']
            + self::summary($files);
    }

    /** Pure functions used by the backup fixture without touching router state. */
    public static function seal(array $files, string $password): array
    {
        self::password($password);
        self::validateFiles($files);
        $plain = json_encode(['files' => $files], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        $packed = gzcompress($plain, 6);
        if (!is_string($packed) || strlen($packed) > self::MAX_BYTES) {
            throw new DomainException('The private data backup exceeds the supported size.');
        }
        $salt = random_bytes(16);
        $nonce = random_bytes(12);
        $key = hash_pbkdf2('sha256', $password, $salt, self::ITERATIONS, 32, true);
        $tag = '';
        $ciphertext = openssl_encrypt($packed, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $nonce, $tag, self::AAD);
        if (!is_string($ciphertext) || strlen($tag) !== 16) {
            throw new RuntimeException('The router could not encrypt the private data backup.');
        }
        $backup = ['format' => self::FORMAT, 'version' => 1, 'kdf' => 'pbkdf2-sha256',
            'iterations' => self::ITERATIONS, 'cipher' => 'aes-256-gcm',
            'salt' => base64_encode($salt), 'nonce' => base64_encode($nonce),
            'tag' => base64_encode($tag), 'data' => base64_encode($ciphertext)];
        if (strlen(json_encode($backup, JSON_THROW_ON_ERROR)) > self::MAX_BYTES) {
            throw new DomainException('The encrypted private data backup exceeds 32 MiB.');
        }
        return $backup;
    }

    public static function open(string $json, string $password): array
    {
        self::password($password);
        if ($json === '' || strlen($json) > self::MAX_BYTES) {
            throw new DomainException('Choose a private data backup of up to 32 MiB.');
        }
        try {
            $envelope = json_decode($json, true, 4, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            throw new DomainException('The private data backup is not valid JSON.');
        }
        if (!is_array($envelope) || array_keys($envelope) !==
            ['format', 'version', 'kdf', 'iterations', 'cipher', 'salt', 'nonce', 'tag', 'data'] ||
            ($envelope['format'] ?? null) !== self::FORMAT || ($envelope['version'] ?? null) !== 1 ||
            ($envelope['kdf'] ?? null) !== 'pbkdf2-sha256' ||
            ($envelope['iterations'] ?? null) !== self::ITERATIONS ||
            ($envelope['cipher'] ?? null) !== 'aes-256-gcm') {
            throw new DomainException('This is not a supported private data backup.');
        }
        $salt = self::decodeBase64($envelope['salt'], 16);
        $nonce = self::decodeBase64($envelope['nonce'], 12);
        $tag = self::decodeBase64($envelope['tag'], 16);
        $ciphertext = self::decodeBase64($envelope['data']);
        $key = hash_pbkdf2('sha256', $password, $salt, self::ITERATIONS, 32, true);
        $packed = openssl_decrypt($ciphertext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $nonce, $tag, self::AAD);
        if (!is_string($packed)) {
            throw new DomainException('The password is incorrect or the private data backup was changed.');
        }
        $plain = @gzuncompress($packed, self::MAX_BYTES);
        if (!is_string($plain)) {
            throw new DomainException('The private data backup could not be decompressed.');
        }
        try {
            $payload = json_decode($plain, true, 8, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            throw new DomainException('The private data backup has invalid contents.');
        }
        if (!is_array($payload) || array_keys($payload) !== ['files'] || !is_array($payload['files'])) {
            throw new DomainException('The private data backup has invalid contents.');
        }
        self::validateFiles($payload['files']);
        return $payload['files'];
    }

    private static function validateFiles(array $files): void
    {
        if (count($files) > 256) {
            throw new DomainException('The private data backup contains too many files.');
        }
        $bytes = 0;
        foreach ($files as $name => $contents) {
            if (!is_string($name) || !self::allowedName($name) || !is_string($contents) ||
                strlen($contents) > 25165824) {
                throw new DomainException('The private data backup contains an unsupported file.');
            }
            $bytes += strlen($contents);
            if ($bytes > self::MAX_BYTES) {
                throw new DomainException('The private data backup exceeds the supported size.');
            }
            $decoded = json_decode($contents, true);
            if (!is_array($decoded)) {
                throw new DomainException('The private data backup contains invalid saved data.');
            }
            if ($name === 'proxy-catalog.json' &&
                (!is_array($decoded['nodes'] ?? null) || !is_array($decoded['feeds'] ?? null))) {
                throw new DomainException('The private data backup contains an invalid proxy catalog.');
            }
        }
    }

    private static function allowedName(string $name): bool
    {
        return in_array($name, ['proxy-catalog.json', 'mullvad-account-binding.json'], true) ||
            preg_match('/^(?:(?:mullvad-login|mullvad-registration|mysterium|ivpn|urnetwork|azire-registration)-[a-f0-9]{64}|vpn-login-(?:azire|nord|pia)-[a-f0-9]{64})\.json$/D', $name) === 1;
    }

    private static function readFile(string $path): string
    {
        $mode = @fileperms($path);
        if (is_link($path) || !is_file($path) || $mode === false || ($mode & 0077) !== 0) {
            throw new RuntimeException('Saved private data has unsafe permissions.');
        }
        $contents = @file_get_contents($path, false, null, 0, 25165825);
        if (!is_string($contents) || strlen($contents) > 25165824) {
            throw new RuntimeException('Saved private data could not be read safely.');
        }
        return $contents;
    }

    private static function proxyCount(array $files): int
    {
        $catalog = isset($files['proxy-catalog.json']) ? json_decode($files['proxy-catalog.json'], true) : null;
        return is_array($catalog['nodes'] ?? null) ? count($catalog['nodes']) : 0;
    }

    private static function summary(array $files): array
    {
        return ['files' => count($files), 'proxyServers' => self::proxyCount($files),
            'savedLogins' => count(array_filter(array_keys($files), static fn (string $name): bool =>
                preg_match('/^(?:mullvad-login|vpn-login|mysterium|ivpn|urnetwork)-/', $name) === 1))];
    }

    private static function decodeBase64(mixed $value, int $expected = 0): string
    {
        $decoded = is_string($value) ? base64_decode($value, true) : false;
        if (!is_string($decoded) || ($expected && strlen($decoded) !== $expected) ||
            strlen($decoded) > self::MAX_BYTES) {
            throw new DomainException('The private data backup has invalid encryption fields.');
        }
        return $decoded;
    }

    private static function password(string $password): void
    {
        if (strlen($password) < 16 || strlen($password) > 256 || preg_match('/[\x00-\x1f\x7f]/', $password)) {
            throw new DomainException('Enter a backup password of 16 to 256 characters.');
        }
    }
}
