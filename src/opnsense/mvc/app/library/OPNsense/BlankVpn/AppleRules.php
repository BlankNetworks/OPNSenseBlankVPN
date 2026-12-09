<?php

declare(strict_types=1);

namespace OPNsense\BlankVpn;

use DomainException;

/** Built-in Apple destinations, separate from the China Rules snapshot. */
final class AppleRules
{
    public const ID = 'fc9bf87f-ea37-4864-94ce-68e45752b660';
    public const MARKER = '@blankvpn-apple';
    public const NAME = 'Apple';
    private const DESTINATIONS = [
        '17.0.0.0/8',
        'aaplimg.com', 'apple-mapkit.com', 'apple.com', 'cdn-apple.com', 'mzstatic.com',
        'apple.news', 'icloud.com', 'icloud-content.com', 'apple-dns.net',
        'apple-cloudkit.com', 'apple-livephotoskit.com', 'itunes.com', 'appstore.com',
        'apple.co', 'me.com', 'appletvapp.apple', 'apzones.com',
        'appldnld.apple.com.edgesuite.net', 'apple-relay.cloudflare.com',
        'apple-relay.fastly-edge.com', 'cp4.cloudflare.com', 'token.safebrowsing.apple',
        'app-site-association.networking.apple',
        '2403:300::/32', '2620:149::/32', '2a01:b740::/32',
    ];

    public static function destinations(): array
    {
        return RepositoryRules::destinations('apple', self::DESTINATIONS);
    }

    public static function digest(): string
    {
        return hash('sha256', implode("\n", self::destinations()));
    }

    public static function service(array $row): array
    {
        return [
            'id' => self::ID, 'name' => self::NAME, 'profile' => $row['profile'] ?? '',
            'domains' => ($row['profile'] ?? '') !== '' ? self::destinations() : [],
            'scope' => 'both', 'managed' => true, 'entryCount' => count(self::destinations()),
        ];
    }

    public static function status(): array
    {
        return RepositoryRules::status('apple', self::DESTINATIONS);
    }

    public static function update(?callable $validate = null): array
    {
        return RepositoryRules::update('apple', 20, $validate);
    }

    public static function restore(?array $status): void
    {
        RepositoryRules::restore('apple', $status);
    }

    public static function ensureList(BlankVpn $model): bool
    {
        $node = $model->services->service->getChild(self::ID);
        if ($node !== null) {
            if ((string)$node->domains !== self::MARKER) {
                throw new DomainException('A custom Multi-Path list uses the reserved Apple identifier.');
            }
            return false;
        }
        $profile = '';
        $include = [];
        foreach ($model->services->service->iterateItems() as $id => $candidate) {
            if (strtolower(trim((string)$candidate->name)) !== 'apple') {
                continue;
            }
            $profile = (string)$candidate->profile;
            $existing = SmartRouting::storedDestinations((string)$candidate->domains);
            $include = array_values(array_diff($existing, self::destinations()));
            if (count($include) > 1000 || strlen(implode(',', $include)) > 131072) {
                throw new DomainException('The existing Apple list is too large to migrate automatically.');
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
