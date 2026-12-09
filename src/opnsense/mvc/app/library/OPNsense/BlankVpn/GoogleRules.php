<?php

declare(strict_types=1);

namespace OPNsense\BlankVpn;

use DomainException;
use RuntimeException;

/** Bundled Google destinations, independent of YouTube. */
final class GoogleRules
{
    public const ID = 'e02b2e11-2bb6-4bbc-b30e-3df0f6d5c7c3';
    public const MARKER = '@blankvpn-google';
    public const NAME = 'Google';
    private const FILE_SHA256 = 'bf831f6a3d2c837a125fabec25ed1e82d90ca3966a797ede61bf3c0eeeaf3d8d';

    public static function destinations(): array
    {
        return RepositoryRules::destinations('google', self::bundled());
    }

    private static function bundled(): array
    {
        static $destinations = null;
        if ($destinations !== null) {
            return $destinations;
        }
        $path = dirname(__DIR__, 6) . '/share/blankvpn/google-rules.txt';
        $text = @file_get_contents($path);
        if (!is_string($text) || !hash_equals(self::FILE_SHA256, hash('sha256', $text))) {
            throw new RuntimeException('The bundled Google rules failed their integrity check. Reinstall the package.');
        }
        $destinations = SmartRouting::destinations($text);
        if (count($destinations) < 1000) {
            throw new RuntimeException('The bundled Google rules are incomplete. Reinstall the package.');
        }
        return $destinations;
    }

    public static function digest(): string
    {
        return hash('sha256', implode("\n", self::destinations()));
    }

    public static function service(array $row): array
    {
        $destinations = self::destinations();
        return [
            'id' => self::ID, 'name' => self::NAME, 'profile' => $row['profile'] ?? '',
            'domains' => ($row['profile'] ?? '') !== '' ? $destinations : [],
            'scope' => 'both', 'managed' => true, 'entryCount' => count($destinations),
        ];
    }

    public static function status(): array
    {
        return RepositoryRules::status('google', self::bundled());
    }

    public static function update(?callable $validate = null): array
    {
        return RepositoryRules::update('google', 1000, $validate);
    }

    public static function restore(?array $status): void
    {
        RepositoryRules::restore('google', $status);
    }

    public static function ensureList(BlankVpn $model): bool
    {
        $node = $model->services->service->getChild(self::ID);
        if ($node !== null) {
            if ((string)$node->domains !== self::MARKER) {
                throw new DomainException('A custom Multi-Path list uses the reserved Google identifier.');
            }
            return false;
        }
        $profile = '';
        $include = [];
        foreach ($model->services->service->iterateItems() as $id => $candidate) {
            if (!in_array(strtolower(trim((string)$candidate->name)), ['google', 'google services'], true)) {
                continue;
            }
            $profile = (string)$candidate->profile;
            $existing = SmartRouting::storedDestinations((string)$candidate->domains);
            $include = array_values(array_diff($existing, self::destinations()));
            if (count($include) > 1000 || strlen(implode(',', $include)) > 131072) {
                throw new DomainException('The existing Google list is too large to migrate automatically.');
            }
            $model->services->service->del($id);
            break;
        }
        $node = $model->services->service->add(self::ID);
        $node->name = self::NAME;
        $node->domains = self::MARKER;
        $node->include = implode(',', $include);
        $node->profile = $profile;
        $node->scope = 'both';
        return true;
    }
}
