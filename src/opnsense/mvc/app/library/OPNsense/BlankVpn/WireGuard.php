<?php

declare(strict_types=1);

namespace OPNsense\BlankVpn;

use OPNsense\Base\BaseModel;
use OPNsense\Base\FieldTypes\InterfaceField;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\Interfaces\NetworkInterface;
use OPNsense\Routing\Gateways;
use OPNsense\Wireguard\Client;
use OPNsense\Wireguard\General;
use OPNsense\Wireguard\Server;
use RuntimeException;

final class WireGuard
{
    private const HANDSHAKE_WINDOW = 300;

    /** Stage objects under the caller's configuration lock. The caller commits and applies them. */
    public static function identityKeys(): array
    {
        $keys = [];
        foreach ((new Server())->servers->server->iterateItems() as $instance) {
            $keys[] = (string)$instance->pubkey;
        }
        return $keys;
    }

    /** Reserve addresses on disabled instances as well so they can be enabled later. */
    public static function tunnelNetworks(string $exceptInstance = ''): array
    {
        $networks = [];
        foreach ((new Server())->servers->server->iterateItems() as $uuid => $instance) {
            if ((string)$uuid === $exceptInstance) {
                continue;
            }
            foreach ($instance->tunneladdress->getValues() as $address) {
                $address = (string)$address;
                if (!str_contains($address, '/')) {
                    $address .= str_contains($address, ':') ? '/128' : '/32';
                }
                $network = Policy::cidr($address, false);
                if ($network !== null) {
                    $networks[] = $network;
                }
            }
        }
        return array_values(array_unique($networks));
    }

    public static function create(string $id, array $identity, array $relay): array
    {
        if (!self::uuid($id)) {
            throw new RuntimeException('The profile identifier is invalid.');
        }

        [$endpoint, $port, $peerKey, $psk] = self::relaySettings($relay);
        self::preflight($endpoint);

        $privateKey = self::key((string)($identity['privateKey'] ?? ''));
        $identityKey = self::key((string)($identity['publicKey'] ?? ''));
        if (
            $identityKey === $peerKey ||
            !hash_equals($identityKey, (new Mullvad())->derivePublicKey($privateKey))
        ) {
            throw new RuntimeException('The WireGuard identity and peer keys are inconsistent.');
        }
        $mtu = self::integer($relay['mtu'] ?? 1420, 1280, 9000, 'MTU');
        $keepalive = self::integer($relay['keepalive'] ?? 25, 0, 65535, 'keepalive');
        $address = self::hostAddress((string)($identity['address'] ?? ''), false);
        $address6 = empty($identity['address6']) ? '' : self::hostAddress((string)$identity['address6'], true);
        $addresses = $address6 === '' ? [$address] : [$address, $address6];
        // The assigned address belongs to the new tunnel and may already be
        // local on another interface when this Mullvad device key is reused.
        // Only the relay endpoint must resolve through the active WAN; testing
        // this inner address would incorrectly resolve to lo0 or a VPN route.
        $previousIpv6 = (new Gateways())->getDefaultGW(null, 'inet6');
        $owner = self::owner($id);
        $nativeServers = new Server();
        $nativeClients = new Client();
        $sharedOwners = [];
        if (!empty($identity['accountBinding'])) {
            foreach (Policy::profiles(new BlankVpn()) as $profile) {
                if (empty($profile['relay']) ||
                    !hash_equals((string)($profile['accountBinding'] ?? ''), (string)$identity['accountBinding']) ||
                    !hash_equals((string)($profile['identityKey'] ?? ''), $identityKey) ||
                    ($profile['address'] ?? '') !== $address || ($profile['address6'] ?? '') !== $address6) {
                    continue;
                }
                if (hash_equals(self::ownedPrivateKey($profile), $privateKey)) {
                    $sharedOwners[$profile['owner']] = true;
                }
            }
        }

        $usedUnits = [];
        foreach ($nativeServers->servers->server->iterateItems() as $current) {
            if ((string)$current->name === $owner) {
                throw new RuntimeException('This Blank VPN & Proxy profile already owns a WireGuard instance.');
            }
            $shared = isset($sharedOwners[(string)$current->name]);
            if (((string)$current->pubkey === $identityKey || (string)$current->privkey === $privateKey) && !$shared) {
                throw new RuntimeException('This WireGuard identity is already used by another instance.');
            }
            $currentAddresses = array_map(
                static fn ($value) => inet_pton(explode('/', $value, 2)[0]),
                $current->tunneladdress->getValues()
            );
            foreach ($addresses as $candidate) {
                if (in_array(inet_pton(explode('/', $candidate, 2)[0]), $currentAddresses, true) && !$shared) {
                    throw new RuntimeException('A WireGuard tunnel address is already used by another instance.');
                }
            }
            $usedUnits['wg' . $current->instance] = true;
        }

        self::ensureUniquePeer($nativeClients, $owner, $peerKey, $endpoint, $port);

        $config = Config::getInstance()->object();
        if (!isset($config->interfaces)) {
            throw new RuntimeException('OPNsense has no interface configuration.');
        }
        foreach ($config->interfaces->children() as $interface) {
            if (strcasecmp((string)$interface->descr, $owner) === 0) {
                throw new RuntimeException('A native interface already uses this Blank VPN & Proxy profile name.');
            }
            $usedUnits[(string)$interface->if] = true;
        }

        $runtime = self::runtimeRecords();
        foreach ($runtime as $record) {
            if (($record['type'] ?? '') === 'interface') {
                $usedUnits[$record['if']] = true;
            }
        }

        $peer = $nativeClients->clients->client->add();
        $peerId = (string)$peer->getAttribute('uuid');
        $peer->name = $owner;
        $peer->pubkey = $peerKey;
        $peer->psk = $psk;
        $peer->serveraddress = $endpoint;
        $peer->serverport = (string)$port;
        $peer->tunneladdress = self::allowedAddresses($address6);
        $peer->keepalive = $keepalive === 0 ? '' : (string)$keepalive;
        self::serialize($nativeClients, 'WireGuard peer');

        $instance = $nativeServers->servers->server->add();
        $instanceId = (string)$instance->getAttribute('uuid');
        $unit = 0;
        while (isset($usedUnits['wg' . $unit])) {
            ++$unit;
        }
        $device = 'wg' . $unit;
        $instance->instance = (string)$unit;
        $instance->name = $owner;
        $instance->pubkey = $identityKey;
        $instance->privkey = $privateKey;
        $instance->tunneladdress = implode(',', $addresses);
        $instance->disableroutes = '1';
        $instance->mtu = (string)$mtu;
        // Native relation choices were loaded before the peer was staged. Refresh this
        // new instance's peer choices from the current in-memory config and keep ownership scoped.
        $instance->peers->setDisableCache('Y');
        $instance->peers->setModel(['template' => [
            'source' => 'OPNsense.Wireguard.Client',
            'items' => 'clients.client',
            'display' => 'name',
            'filters' => ['name' => '/^' . $owner . '$/D'],
        ]]);
        $instance->peers->eventPostLoading();
        $instance->peers = $peerId;
        self::serialize($nativeServers, 'WireGuard instance');
        $general = new General();
        if ((string)$general->enabled !== '1') {
            $general->enabled = '1';
            self::serialize($general, 'WireGuard service');
        }

        $logical = self::createInterface($device, $owner);
        $gateway = strtoupper($owner) . '_4';
        $gateway6 = $address6 !== '' ? strtoupper($owner) . '_6' : '';
        $gatewayModel = new Gateways();
        $gatewayId = self::addGateway($gatewayModel, $gateway, $logical, 'inet');
        $gateway6Id = $gateway6 === '' ? '' : self::addGateway($gatewayModel, $gateway6, $logical, 'inet6');
        self::serialize($gatewayModel, 'WireGuard gateways');
        self::validateDefaultGateway($gateway);
        $nextIpv6 = (new Gateways())->getDefaultGW(null, 'inet6');
        if (!empty($previousIpv6['gateway']) && $previousIpv6['name'] !== ($nextIpv6['name'] ?? '')) {
            throw new RuntimeException('The existing IPv6 default gateway must take precedence over Blank VPN & Proxy gateways.');
        }

        return [
            'instance' => $instanceId,
            'peer' => $peerId,
            'interface' => $device,
            'logicalInterface' => $logical,
            'gateway' => $gateway,
            'gatewayId' => $gatewayId,
            'gateway6' => $gateway6,
            'gateway6Id' => $gateway6Id,
            'owner' => $owner,
            'address' => $address,
            'address6' => $address6,
            'endpoint' => $endpoint,
            'port' => $port,
            'mtu' => $mtu,
            'keepalive' => $keepalive,
            'peerKey' => $peerKey,
            'identityKey' => $identityKey,
            'privateFingerprint' => hash('sha256', $privateKey),
            'pskFingerprint' => $psk === '' ? '' : hash('sha256', $psk),
            'identity' => (string)($identity['id'] ?? substr(hash('sha256', $identityKey), 0, 16)),
        ];
    }

    public static function ownedPrivateKey(array $profile): string
    {
        [$servers] = self::ownedObjects($profile);
        return (string)$servers->getNodeByReference('servers.server.' . self::instanceId($profile))->privkey;
    }

    /** Change only the remote peer of an owned tunnel. */
    public static function retarget(array $profile, array $relay): array
    {
        [$servers, $peers] = self::ownedObjects($profile);
        self::checkOtherPeerReferences($servers, $profile);
        [$endpoint, $port, $peerKey, $psk] = self::relaySettings($relay);
        self::preflight($endpoint);
        if ($peerKey === $profile['identityKey']) {
            throw new RuntimeException('The WireGuard identity and peer keys are inconsistent.');
        }
        self::ensureUniquePeer($peers, $profile['owner'], $peerKey, $endpoint, $port, $profile['peer']);

        $updated = array_replace($profile, [
            'endpoint' => $endpoint,
            'port' => $port,
            'peerKey' => $peerKey,
            'pskFingerprint' => $psk === '' ? '' : hash('sha256', $psk),
        ]);
        if ($updated === $profile) {
            return $profile;
        }
        $peer = $peers->getNodeByReference('clients.client.' . $profile['peer']);
        $peer->pubkey = $peerKey;
        $peer->psk = $psk;
        $peer->serveraddress = $endpoint;
        $peer->serverport = (string)$port;
        self::serialize($peers, 'WireGuard peer');

        return $updated;
    }

    /** Replace an issued Proton credential in place so assignments keep their interface and gateway. */
    public static function replaceProton(array $profile, array $config, array $relay): array
    {
        [$servers, $peers] = self::ownedObjects($profile);
        self::checkOtherPeerReferences($servers, $profile);
        [$endpoint, $port, $peerKey, $psk] = self::relaySettings($relay);
        self::preflight($endpoint);
        $privateKey = self::key($config['privateKey']);
        $identityKey = (new Mullvad())->derivePublicKey($privateKey);
        if ($identityKey === $peerKey || $psk !== '') {
            throw new \DomainException('Choose a Proton-issued client configuration with a distinct peer key and no preshared key.');
        }
        foreach ($servers->servers->server->iterateItems() as $id => $instance) {
            if ($id !== $profile['instance'] && ((string)$instance->pubkey === $identityKey || (string)$instance->privkey === $privateKey)) {
                throw new \DomainException('This WireGuard credential already belongs to another tunnel. Generate a separate Proton configuration for this tunnel.');
            }
        }
        self::ensureUniquePeer($peers, $profile['owner'], $peerKey, $endpoint, $port, $profile['peer']);
        $address = self::hostAddress($config['address'], false);
        $address6 = empty($config['address6']) ? '' : self::hostAddress($config['address6'], true);
        if (($address6 === '') !== empty($profile['address6'])) {
            throw new \DomainException($address6 === ''
                ? 'This tunnel has an IPv6 gateway. Choose a configuration with IPv6, or add a separate IPv4-only tunnel.'
                : 'This tunnel is IPv4-only. Select IPv4 only to keep its assignments, or add a separate dual-stack tunnel.');
        }
        $mtu = self::integer($config['mtu'] ?? 1420, 1280, 9000, 'MTU');
        $keepalive = self::integer($config['keepalive'] ?? 0, 0, 65535, 'keepalive');
        $updated = array_replace($profile, [
            'address' => $address, 'address6' => $address6, 'endpoint' => $endpoint, 'port' => $port,
            'peerKey' => $peerKey, 'identityKey' => $identityKey, 'privateFingerprint' => hash('sha256', $privateKey),
            'identity' => substr(hash('sha256', $identityKey), 0, 16), 'pskFingerprint' => '',
            'mtu' => $mtu, 'keepalive' => $keepalive, 'dns' => array_values(array_slice($config['dns'], 0, 4)),
        ]);
        if ($updated === $profile) {
            return $profile;
        }
        $peer = $peers->getNodeByReference('clients.client.' . $profile['peer']);
        $peer->pubkey = $peerKey;
        $peer->psk = '';
        $peer->serveraddress = $endpoint;
        $peer->serverport = (string)$port;
        $peer->keepalive = $keepalive === 0 ? '' : (string)$keepalive;
        $instance = $servers->getNodeByReference('servers.server.' . $profile['instance']);
        $instance->pubkey = $identityKey;
        $instance->privkey = $privateKey;
        $instance->tunneladdress = $address . ($address6 === '' ? '' : ',' . $address6);
        $instance->mtu = (string)$mtu;
        self::serialize($peers, 'WireGuard peer');
        self::serialize($servers, 'WireGuard instance');
        return $updated;
    }

    /** Stage a change to the owned Mullvad peer without changing its address or identity. */
    public static function setMullvadPort(array $profile, int $port): array
    {
        if (empty($profile['relay']) || !in_array($port, Mullvad::WIREGUARD_PORTS, true)) {
            throw new \DomainException('Choose a saved Mullvad server and a supported WireGuard UDP port.');
        }
        [, $peers] = self::ownedObjects($profile);
        self::checkUnderlay($profile['endpoint']);
        self::ensureUniquePeer($peers, $profile['owner'], $profile['peerKey'], $profile['endpoint'], $port, $profile['peer']);
        $peer = $peers->getNodeByReference('clients.client.' . $profile['peer']);
        $peer->serverport = (string)$port;
        self::serialize($peers, 'WireGuard peer');
        return array_replace($profile, ['port' => $port]);
    }

    /** Update only the owned WireGuard addresses after Mullvad restores its device key. */
    public static function restoreMullvadDevice(array $profile, array $device): array
    {
        if (empty($profile['relay']) || !hash_equals((string)($profile['identityKey'] ?? ''),
            (string)($device['publicKey'] ?? ''))) {
            throw new RuntimeException('The restored Mullvad device does not match this saved tunnel.');
        }
        [$servers, $peers] = self::ownedObjects($profile);
        $address = self::hostAddress((string)($device['address'] ?? ''), false);
        $address6 = self::hostAddress((string)($device['address6'] ?? ''), true);
        self::checkUnderlay();
        $sharedOwners = [];
        foreach (Policy::profiles(new BlankVpn()) as $otherProfile) {
            if (($otherProfile['id'] ?? '') !== ($profile['id'] ?? '') &&
                !empty($otherProfile['relay']) && !empty($profile['accountBinding']) &&
                ($otherProfile['accountBinding'] ?? '') === ($profile['accountBinding'] ?? null) &&
                ($otherProfile['identityKey'] ?? '') === $profile['identityKey']) {
                self::ownedPrivateKey($otherProfile);
                $sharedOwners[$otherProfile['owner']] = true;
            }
        }
        foreach ($servers->servers->server->iterateItems() as $id => $other) {
            if ($id === self::instanceId($profile)) {
                continue;
            }
            foreach ($other->tunneladdress->getValues() as $existing) {
                if (in_array($existing, [$address, $address6], true) &&
                    !isset($sharedOwners[(string)$other->name])) {
                    throw new RuntimeException('Mullvad assigned an address already used by another WireGuard tunnel.');
                }
            }
        }
        $instance = $servers->getNodeByReference('servers.server.' . self::instanceId($profile));
        $instance->tunneladdress = $address . ',' . $address6;
        self::serialize($servers, 'WireGuard instance');
        $peer = $peers->getNodeByReference('clients.client.' . $profile['peer']);
        $peer->tunneladdress = self::allowedAddresses($address6);
        self::serialize($peers, 'WireGuard peer');
        return array_replace($profile, ['address' => $address, 'address6' => $address6,
            'identity' => (string)$device['id']]);
    }

    public static function preflight(?string $endpoint = null): void
    {
        if ((string)(new General())->enabled !== '1') {
            foreach ((new Server())->servers->server->iterateItems() as $instance) {
                if ((string)$instance->enabled === '1') {
                    throw new RuntimeException('Review and enable the existing OPNsense WireGuard service before adding a Blank VPN & Proxy exit.');
                }
            }
        }

        $model = new Gateways();
        $config = Config::getInstance()->object();
        if (
            count(iterator_to_array($model->gateway_item->iterateItems())) === 0 &&
            !empty($config->gateways->gateway_item)
        ) {
            throw new RuntimeException('The router is using legacy gateway entries. Review native gateway migration before adding an exit.');
        }

        self::checkUnderlay($endpoint);
        self::validateDefaultGateway('');
    }

    public static function setEnabled(array $profile, bool $enabled): void
    {
        [$servers] = self::ownedObjects($profile);
        $instance = $servers->getNodeByReference('servers.server.' . self::instanceId($profile));
        $instance->enabled = $enabled ? '1' : '0';
        self::serialize($servers, 'WireGuard instances');
    }

    public static function check(array $profile): array
    {
        return self::checkProfile($profile, self::routeInterface(...));
    }

    /** Validate saved ownership without requiring a reachable provider endpoint. */
    public static function configured(array $profile): bool
    {
        if (!empty($profile['disabled'])) {
            return false;
        }
        try {
            self::ownedObjects($profile);
            return true;
        } catch (RuntimeException) {
            return false;
        }
    }

    public static function checkProfiles(array $profiles): array
    {
        $routeInterface = self::routeLookup();
        return array_map(static fn (array $profile): array => self::checkProfile($profile, $routeInterface), $profiles);
    }

    private static function routeLookup(): callable
    {
        $interfaces = [];
        return static function (string $destination) use (&$interfaces): string {
            return $interfaces[$destination] ??= self::routeInterface($destination);
        };
    }

    private static function checkProfile(array $profile, callable $routeInterface): array
    {
        try {
            if (!empty($profile['disabled'])) {
                return ['ok' => false, 'error' => 'This VPN tunnel is disabled.'];
            }
            self::ownedObjects($profile);
            if ((string)(new General())->enabled !== '1') {
                throw new RuntimeException('The OPNsense WireGuard service is disabled.');
            }
            self::checkUnderlay((string)$profile['endpoint'], $routeInterface);
            return ['ok' => true];
        } catch (RuntimeException $exception) {
            return ['ok' => false, 'error' => $exception->getMessage()];
        }
    }

    /** Stage removal of the owned objects. Native apply then removes the retired runtime instance. */
    public static function remove(array $profile): void
    {
        [$servers, $peers, $gateways] = self::removalObjects($profile);
        $config = Config::getInstance()->object();
        $logical = $profile['logicalInterface'];
        $servers->servers->server->del($profile['instance']);
        self::serialize($servers, 'WireGuard instances');
        $peers->clients->client->del($profile['peer']);
        self::serialize($peers, 'WireGuard peers');
        $gateways->gateway_item->del($profile['gatewayId']);
        if (!empty($profile['gateway6Id'])) {
            $gateways->gateway_item->del($profile['gateway6Id']);
        }
        self::serialize($gateways, 'WireGuard gateways');
        unset($config->interfaces->$logical);
        (new InterfaceField())->resetStaticOptions();
    }

    public static function validateRemoval(array $profile): void
    {
        self::removalObjects($profile);
    }

    private static function removalObjects(array $profile): array
    {
        [$servers, $peers, $gateways] = self::ownedObjects($profile);
        $config = Config::getInstance()->object();
        $logical = $profile['logicalInterface'];
        $gatewayNames = array_filter([$profile['gateway'], $profile['gateway6'] ?? '']);
        self::checkOtherPeerReferences($servers, $profile);
        foreach ($gateways->gatewayIterator() as $gateway) {
            if ($gateway['interface'] === $logical && !in_array($gateway['name'], $gatewayNames, true)) {
                throw new RuntimeException('Another native gateway uses this interface. Remove that reference first.');
            }
        }
        self::checkRemovalReferences($config, $logical, $gatewayNames);
        if (isset((new NetworkInterface())->get_if_todo()[$logical])) {
            throw new RuntimeException('Apply or discard the pending native interface change before removing this profile.');
        }

        return [$servers, $peers, $gateways];
    }

    public static function apply(?array $profile = null): void
    {
        $backend = new Backend();
        if (trim($backend->configdpRun('template reload', ['OPNsense/Wireguard'])) !== 'OK') {
            throw new RuntimeException('OPNsense could not render the native WireGuard configuration.');
        }

        $arguments = [];
        if ($profile !== null) {
            $arguments[] = self::instanceId($profile);
        }
        if (trim($backend->configdpRun('wireguard configure', $arguments)) !== 'OK') {
            throw new RuntimeException('OPNsense could not apply the WireGuard configuration.');
        }
        if ($profile !== null) {
            $status = self::status($profile);
            if (
                !$status['available'] || !$status['peerPresent'] ||
                $status['endpoint'] !== $profile['endpoint'] . ':' . $profile['port']
            ) {
                throw new RuntimeException('The configured WireGuard interface and peer did not appear in the kernel.');
            }
        }
    }

    public static function applyRemoval(array $profile): void
    {
        self::applyRemovals([$profile]);
    }

    public static function applyRemovals(array $profiles): void
    {
        self::apply();
        $interfaces = array_column($profiles, 'interface');
        foreach (self::runtimeRecords() as $record) {
            if (($record['type'] ?? '') === 'interface' && in_array($record['if'] ?? '', $interfaces, true)) {
                throw new RuntimeException('The retired WireGuard device is still present in the kernel.');
            }
        }
    }

    public static function status(array $profile, ?array $records = null): array
    {
        $available = false;
        $peerPresent = false;
        $handshake = null;
        $endpoint = null;
        $received = null;
        $sent = null;

        foreach ($records ?? self::runtimeRecords() as $record) {
            if (($record['if'] ?? '') !== ($profile['interface'] ?? '')) {
                continue;
            }
            if (
                ($record['type'] ?? '') === 'interface' &&
                ($record['public-key'] ?? '') === ($profile['identityKey'] ?? '')
            ) {
                $available = ($record['status'] ?? '') === 'up';
            } elseif (
                ($record['type'] ?? '') === 'peer' &&
                ($record['public-key'] ?? '') === ($profile['peerKey'] ?? '')
            ) {
                $peerPresent = true;
                $handshake = (int)($record['latest-handshake'] ?? 0) ?: null;
                $endpoint = $record['endpoint'] ?? null;
                $received = $record['transfer-rx'] ?? null;
                $sent = $record['transfer-tx'] ?? null;
            }
        }

        $status = !$available || !$peerPresent ? 'unavailable' : 'awaiting handshake';
        if ($available && $peerPresent && $handshake !== null) {
            $age = time() - $handshake;
            $status = $age >= 0 && $age <= self::HANDSHAKE_WINDOW ? 'recent handshake' : 'stale handshake';
        }
        return [
            'available' => $available,
            'peerPresent' => $peerPresent,
            'handshake' => $handshake,
            'endpoint' => $endpoint,
            'received' => $received,
            'sent' => $sent,
            'status' => $status,
        ];
    }

    public static function runtimeRecords(): array
    {
        $data = json_decode((new Backend())->configdRun('wireguard show', false, 8), true);
        return is_array($data['records'] ?? null) ? $data['records'] : [];
    }

    public static function pingRelay(string $address): array
    {
        // The API obtains the address from Mullvad’s normalized catalog.
        if (!filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 | FILTER_FLAG_GLOBAL_RANGE)) {
            throw new \DomainException('The relay has no public IPv4 endpoint.');
        }
        if (!is_executable('/sbin/ping')) {
            throw new RuntimeException('The FreeBSD ping utility is unavailable.');
        }
        $output = Resolver::command(['/sbin/ping', '-n', '-c', '1', '-W', '1500', '-t', '3', $address], false);
        $replied = preg_match('/\btime[=<]([0-9]+(?:[.,][0-9]+)?) ms\b/', $output, $matches) === 1;
        if (!$replied && !preg_match('/\b[0-9]+ packets? transmitted\b/', $output)) {
            throw new RuntimeException('OPNsense could not send a ping to the relay. Check the router’s IPv4 WAN route.');
        }
        return ['replied' => $replied, 'milliseconds' => $replied ? (float)str_replace(',', '.', $matches[1]) : null];
    }

    /**
     * The caller supplies only endpoints with a verified source-bound output route and fallback
     * block in the running firewall. The result describes reachability from the router.
     */
    public static function probe(array $profile, array $protectedTargets = []): array
    {
        $status = self::status($profile);
        if (!$status['available'] || !$status['peerPresent']) {
            return ['reachable' => null, 'checkedAt' => null, 'status' => 'unverified',
                'detail' => 'The WireGuard interface or peer is missing from the kernel.'];
        }

        $result = self::probeSource($profile, $protectedTargets);
        if ($status['status'] === 'recent handshake') {
            return $result;
        }

        // Allow a test to initiate the first handshake. A responsive HTTPS
        // server cannot establish health for a peer the kernel never reached.
        if ($protectedTargets !== []) {
            $status = self::status($profile);
            if ($result['reachable'] !== true && $status['available'] && $status['peerPresent'] &&
                $status['status'] !== 'recent handshake') {
                // A fresh selection can still be completing its first
                // handshake after the initial protected HTTPS attempts.
                usleep(250000);
                $result = self::probeSource($profile, $protectedTargets);
                $status = self::status($profile);
            }
        }
        if ($status['available'] && $status['peerPresent'] && $status['status'] !== 'recent handshake') {
            $port = (int)($profile['port'] ?? 0);
            $where = $port > 0 ? ' on UDP ' . $port : '';
            return ['reachable' => false, 'checkedAt' => time(), 'status' => 'probe failed', 'milliseconds' => null,
                'detail' => 'The server has no recent WireGuard handshake' . $where . '. Check whether the relay replied.'];
        }
        if ($result['reachable'] === true && $status['status'] !== 'recent handshake') {
            return ['reachable' => null, 'checkedAt' => null, 'status' => 'unverified',
                'detail' => 'OPNsense could not verify the WireGuard handshake after testing.'];
        }
        return $result;
    }

    public static function probeSource(array $profile, array $protectedTargets): array
    {
        $address = explode('/', $profile['address'] ?? '', 2)[0];
        if (!filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            return ['reachable' => null, 'checkedAt' => null, 'status' => 'unverified',
                'detail' => 'The tunnel has no usable IPv4 source address.'];
        }
        $targets = array_intersect_key(Policy::PROBE_TARGETS, array_fill_keys($protectedTargets, true));
        if ($targets === []) {
            return ['reachable' => null, 'checkedAt' => null, 'status' => 'unverified',
                'detail' => 'The protected tunnel test route is unavailable.'];
        }
        if (!function_exists('curl_init')) {
            throw new RuntimeException('The OPNsense PHP cURL extension is unavailable.');
        }
        $wrongPath = false;
        $unverified = false;
        foreach ($targets as $destination => $target) {
            $marker = Policy::marker('probe', $profile['id'] . $destination);
            $probe = self::probeEndpoint($address, $destination, $target['host'], $target['path'], $profile['interface'],
                $marker, Resolver::probeSourcePorts($profile));
            if ($probe['status'] === 'reachable') {
                return ['reachable' => true, 'checkedAt' => time(), 'status' => 'reachable',
                    'milliseconds' => $probe['milliseconds'], 'detail' => null];
            }
            $wrongPath = $wrongPath || $probe['status'] === 'wrong path';
            $unverified = $unverified || $probe['status'] === 'unverified';
        }
        if ($wrongPath) {
            return ['reachable' => false, 'checkedAt' => time(), 'status' => 'probe failed', 'milliseconds' => null,
                'detail' => 'HTTPS responded without a matching bidirectional firewall state through the selected tunnel.'];
        }
        if ($unverified) {
            return ['reachable' => null, 'checkedAt' => null, 'status' => 'unverified',
                'detail' => 'OPNsense could not read the firewall state to confirm the HTTPS path.'];
        }
        if (count($targets) !== count(Policy::PROBE_TARGETS)) {
            return ['reachable' => null, 'checkedAt' => null, 'status' => 'unverified',
                'detail' => 'The tested endpoint did not respond. A second protected test route is unavailable.'];
        }
        return ['reachable' => false, 'checkedAt' => time(), 'status' => 'probe failed', 'milliseconds' => null,
            'detail' => 'Neither independent HTTPS endpoint responded through the tunnel.'];
    }

    private static function probeEndpoint(
        string $address,
        string $destination,
        string $host,
        string $path,
        string $interface,
        string $marker,
        ?array $sourcePorts
    ): array {
        $curl = curl_init('https://' . $host . $path);
        if ($curl === false) {
            throw new RuntimeException('OPNsense could not initialize the HTTPS tunnel test.');
        }
        $body = '';
        $options = [
            CURLOPT_INTERFACE => $address,
            CURLOPT_RESOLVE => [$host . ':' . Policy::PROBE_PORT . ':' . $destination],
            CURLOPT_IPRESOLVE => CURL_IPRESOLVE_V4,
            CURLOPT_PROXY => '',
            CURLOPT_PROTOCOLS_STR => 'HTTPS',
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_HTTPHEADER => ['Accept: application/dns-json'],
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            // PF route-to selects the tunnel after the local TCP stack chooses its
            // segment size from the WAN route. A large hybrid TLS ClientHello can
            // exceed the tunnel MTU and fail with EMSGSIZE despite a healthy peer.
            // Keep TLS 1.3 available while bounding this diagnostic handshake.
            CURLOPT_SSL_EC_CURVES => 'X25519',
            CURLOPT_CONNECTTIMEOUT => 3,
            CURLOPT_TIMEOUT => 4,
            CURLOPT_WRITEFUNCTION => static function ($handle, $chunk) use (&$body) {
                if (strlen($body) + strlen($chunk) > 8192) {
                    return 0;
                }
                $body .= $chunk;
                return strlen($chunk);
            },
        ];
        if ($sourcePorts !== null) {
            $options[CURLOPT_LOCALPORT] = $sourcePorts[0];
            $options[CURLOPT_LOCALPORTRANGE] = $sourcePorts[1] - $sourcePorts[0] + 1;
        }
        if (!curl_setopt_array($curl, $options)) {
            throw new RuntimeException('OPNsense could not configure the protected HTTPS tunnel test.');
        }
        $transport = curl_exec($curl) === true;
        $info = curl_getinfo($curl);
        $answer = json_decode($body, true);
        $reachable = $transport &&
            ($info['http_code'] ?? 0) === 200 &&
            ($info['local_ip'] ?? '') === $address &&
            ($info['primary_ip'] ?? '') === $destination &&
            ($answer['Status'] ?? null) === 0;
        if (!$reachable || empty($info['local_port'])) {
            return ['status' => 'failed'];
        }

        // A source-bound socket still reports the bound IP and port when WAN
        // source NAT translates the packet. Verify the live per-flow PF route.
        $sourcePort = (int)$info['local_port'];
        $raw = (new Backend())->configdpRun(
            'filter list states', [$address . ':' . $sourcePort, '8', '0', $marker, ''], false, 3
        );
        $states = json_decode((string)$raw, true)['details'] ?? null;
        if (!is_array($states)) {
            return ['status' => 'unverified'];
        }
        if (!self::probeStateConfirmed($states, $address, $sourcePort, $destination, $interface, $marker)) {
            return ['status' => 'wrong path'];
        }
        return ['status' => 'reachable', 'milliseconds' => round($info['total_time'] * 1000, 1)];
    }

    private static function probeStateConfirmed(
        array $states,
        string $address,
        int $sourcePort,
        string $destination,
        string $interface,
        string $marker
    ): bool {
        foreach ($states as $state) {
            if (($state['label'] ?? '') === $marker && ($state['proto'] ?? '') === 'tcp' &&
                ($state['direction'] ?? '') === 'out' && ($state['src_addr'] ?? '') === $address &&
                (int)($state['src_port'] ?? 0) === $sourcePort && ($state['dst_addr'] ?? '') === $destination &&
                (int)($state['dst_port'] ?? 0) === Policy::PROBE_PORT && empty($state['nat_addr']) &&
                str_ends_with((string)($state['route-to'] ?? ''), '@' . $interface) &&
                ($state['pkts'][0] ?? 0) > 0 && ($state['pkts'][1] ?? 0) > 0) {
                return true;
            }
        }
        return false;
    }

    private static function createInterface(string $device, string $owner): string
    {
        $config = Config::getInstance()->object();
        $interfaces = new NetworkInterface();
        $pending = $interfaces->get_if_todo();
        $number = 1;
        do {
            $logical = 'opt' . $number++;
        } while (isset($config->interfaces->$logical) || isset($pending[$logical]));

        foreach ($pending as $change) {
            if (($change['pending']['if'] ?? '') === $device) {
                throw new RuntimeException('A pending OPNsense interface change uses this WireGuard device.');
            }
        }

        // Use the native model's compatibility mapping without applying unrelated pending GUI edits.
        $entry = $interfaces->interface->add($logical);
        $entry->if = $device;
        $entry->descr = $owner;
        $entry->enable = '1';
        $entry->lock = '1';
        $entry->gateway_interface = '1';

        $new = $config->interfaces->addChild($logical);
        foreach ($entry->toLegacy() as $name => $value) {
            $new->$name = $value;
        }
        (new InterfaceField())->resetStaticOptions();

        return $logical;
    }

    private static function addGateway(Gateways $model, string $name, string $logical, string $family): string
    {
        $gateway = $model->gateway_item->add();
        $gateway->name = $name;
        $gateway->descr = 'Blank VPN & Proxy ' . $name;
        $gateway->interface = $logical;
        $gateway->ipprotocol = $family;
        $gateway->monitor_disable = '1';
        $gateway->monitor_noroute = '1';
        $gateway->priority = '255';
        return (string)$gateway->getAttribute('uuid');
    }

    private static function ownedObjects(array $profile): array
    {
        $id = (string)($profile['id'] ?? '');
        $owner = (string)($profile['owner'] ?? '');
        $logical = (string)($profile['logicalInterface'] ?? '');
        $device = (string)($profile['interface'] ?? '');
        if (
            ($id !== '' && (!self::uuid($id) || self::owner($id) !== $owner)) ||
            !preg_match('/^bvpn_[a-f0-9]{20}$/D', $owner) ||
            !preg_match('/^opt[1-9][0-9]*$/D', $logical) ||
            !preg_match('/^wg[0-9]+$/D', $device) ||
            !self::uuid((string)($profile['peer'] ?? ''))
        ) {
            throw new RuntimeException('The WireGuard ownership record is invalid.');
        }
        $servers = new Server();
        $peers = new Client();
        $gateways = new Gateways();
        $instance = $servers->getNodeByReference('servers.server.' . self::instanceId($profile));
        $peer = $peers->getNodeByReference('clients.client.' . $profile['peer']);
        $config = Config::getInstance()->object();
        $interface = $config->interfaces->$logical ?? null;
        $expectedAddresses = array_filter([(string)($profile['address'] ?? ''), (string)($profile['address6'] ?? '')]);

        if (
            $instance === null || $peer === null || $interface === null ||
            (string)$instance->name !== $owner || (string)$peer->name !== $owner ||
            'wg' . $instance->instance !== $device || (string)$interface->if !== $device ||
            (string)$interface->descr !== $owner || (string)$interface->enable !== '1' ||
            (string)$interface->gateway_interface !== '1' ||
            !empty((string)$interface->ipaddr) || !empty((string)$interface->ipaddrv6) ||
            (string)$instance->enabled !== (!empty($profile['disabled']) ? '0' : '1') || (string)$peer->enabled !== '1' ||
            (string)$instance->disableroutes !== '1' || !$instance->gateway->isEmpty() ||
            !$instance->carp_depend_on->isEmpty() || (int)(string)$instance->mtu !== (int)($profile['mtu'] ?? 1420) ||
            (string)$instance->peers !== $profile['peer'] ||
            (string)$instance->pubkey !== ($profile['identityKey'] ?? '') ||
            hash('sha256', (string)$instance->privkey) !== ($profile['privateFingerprint'] ?? '') ||
            $instance->tunneladdress->getValues() !== array_values($expectedAddresses) ||
            (string)$peer->pubkey !== ($profile['peerKey'] ?? '') ||
            (!$peer->psk->isEmpty() ? hash('sha256', (string)$peer->psk) : '') !== ($profile['pskFingerprint'] ?? '') ||
            (string)$peer->serveraddress !== ($profile['endpoint'] ?? '') ||
            (int)(string)$peer->serverport !== (int)($profile['port'] ?? 0) ||
            (int)(string)$peer->keepalive !== (int)($profile['keepalive'] ?? 25) ||
            (string)$peer->tunneladdress !== self::allowedAddresses((string)($profile['address6'] ?? ''))
        ) {
            throw new RuntimeException('The native WireGuard configuration changed outside Blank VPN & Proxy. Review its owned objects.');
        }

        foreach (['inet' => '', 'inet6' => '6'] as $family => $suffix) {
            $name = (string)($profile['gateway' . $suffix] ?? '');
            $uuid = (string)($profile['gateway' . $suffix . 'Id'] ?? '');
            if ($suffix === '6' && $name === '' && $uuid === '' && empty($profile['address6'])) {
                continue;
            }
            $gateway = self::uuid($uuid) ? $gateways->getNodeByReference('gateway_item.' . $uuid) : null;
            $expectedName = strtoupper($owner) . ($suffix === '' ? '_4' : '_6');
            if (
                $gateway === null || $name !== $expectedName || (string)$gateway->name !== $name ||
                (string)$gateway->interface !== $logical || (string)$gateway->ipprotocol !== $family ||
                !$gateway->gateway->isEmpty() || !$gateway->disabled->isEmpty() ||
                !$gateway->force_down->isEmpty() || !$gateway->defaultgw->isEmpty() ||
                (string)$gateway->monitor_disable !== '1' || (string)$gateway->priority !== '255'
            ) {
                throw new RuntimeException('The Blank VPN & Proxy gateway changed outside Blank VPN & Proxy. Review its native settings.');
            }
        }

        return [$servers, $peers, $gateways];
    }

    private static function checkRemovalReferences(\SimpleXMLElement $config, string $logical, array $gatewayNames): void
    {
        $paths = [
            '/opnsense/filter/rule', '/opnsense/nat/rule', '/opnsense/nat/outbound/rule',
            '/opnsense/staticroutes/route', '/opnsense/ifgroups/ifgroupentry', '/opnsense/bridges/bridged',
            '/opnsense/OPNsense/Firewall/Filter/rules/rule', '/opnsense/OPNsense/Firewall/Filter/snatrules/rule',
            '/opnsense/OPNsense/Firewall/Filter/npt', '/opnsense/OPNsense/Firewall/Filter/onetoone',
            '/opnsense/gateways/gateway_group/item', '/opnsense/gateways/gateway_group/item2',
            '/opnsense/gateways/gateway_group/item3', '/opnsense/gateways/gateway_group/item4',
            '/opnsense/gateways/gateway_group/item5',
        ];
        foreach ($paths as $path) {
            foreach ($config->xpath($path) ?: [] as $node) {
                $interfaces = explode(',', (string)$node->interface . ',' . (string)$node->members . ',' . (string)$node->if);
                $targets = explode(',', (string)$node->gateway . ',' . (string)$node);
                foreach ($targets as &$target) {
                    $target = explode('|', $target, 2)[0];
                }
                unset($target);
                if (in_array($logical, $interfaces, true) || array_intersect($gatewayNames, $targets)) {
                    throw new RuntimeException('A native rule, route, or group still references this Blank VPN & Proxy gateway or interface.');
                }
            }
        }
    }

    private static function serialize(BaseModel $model, string $name): void
    {
        // Native serializeToConfig can include field values in validation logs. Catch errors first.
        if (count($model->performValidation()) !== 0) {
            throw new RuntimeException("OPNsense rejected the {$name} model. Review conflicts in the native configuration.");
        }
        $model->serializeToConfig();
    }

    private static function relaySettings(array $relay): array
    {
        return [
            self::endpoint((string)($relay['ipv4'] ?? $relay['host'] ?? '')),
            self::integer($relay['port'] ?? 51820, 1, 65535, 'endpoint port'),
            self::key((string)($relay['publicKey'] ?? '')),
            !empty($relay['presharedKey']) ? self::key((string)$relay['presharedKey']) : '',
        ];
    }

    private static function ensureUniquePeer(
        Client $clients,
        string $owner,
        string $peerKey,
        string $endpoint,
        int $port,
        string $skip = ''
    ): void {
        foreach ($clients->clients->client->iterateItems() as $uuid => $current) {
            if ($uuid === $skip) {
                continue;
            }
            if (
                (string)$current->name === $owner ||
                ((string)$current->pubkey === $peerKey && (string)$current->serveraddress === $endpoint &&
                    ((int)(string)$current->serverport ?: 51820) === $port)
            ) {
                throw new RuntimeException('This relay already has a WireGuard peer. Reuse its existing tunnel.');
            }
        }
    }

    private static function checkOtherPeerReferences(Server $servers, array $profile): void
    {
        foreach ($servers->servers->server->iterateItems() as $uuid => $server) {
            if ($uuid !== $profile['instance'] && in_array($profile['peer'], $server->peers->getValues(), true)) {
                throw new RuntimeException('Another WireGuard instance references this peer. Remove that reference first.');
            }
        }
    }

    private static function integer(mixed $value, int $minimum, int $maximum, string $field): int
    {
        $number = filter_var($value, FILTER_VALIDATE_INT, [
            'options' => ['min_range' => $minimum, 'max_range' => $maximum],
        ]);
        if ($number === false) {
            throw new RuntimeException("The WireGuard {$field} is invalid.");
        }
        return $number;
    }

    private static function endpoint(string $host): string
    {
        if (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            return $host;
        }
        if (!filter_var($host, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME) || !str_contains($host, '.')) {
            throw new RuntimeException('An IPv4 endpoint or an IPv4-resolvable WireGuard hostname is required.');
        }
        $resolved = gethostbyname($host);
        if (!filter_var($resolved, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            throw new RuntimeException('The WireGuard endpoint has no usable IPv4 address.');
        }
        return $resolved;
    }

    private static function routeInterface(string $destination): string
    {
        if ($destination !== 'default' && !filter_var($destination, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            return '';
        }
        $process = proc_open(
            ['/sbin/route', '-n', 'get', '-inet', $destination],
            [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['file', '/dev/null', 'w']],
            $pipes
        );
        if (!is_resource($process)) {
            return '';
        }
        $output = stream_get_contents($pipes[1], 8192);
        fclose($pipes[1]);
        return proc_close($process) === 0 && !preg_match('/^\s*flags:.*(?:BLACKHOLE|REJECT)/m', $output) &&
            preg_match('/^\s*interface:\s*([\w.-]+)\s*$/m', $output, $match)
            ? $match[1]
            : '';
    }

    private static function validateDefaultGateway(string $newGateway): void
    {
        $default = (new Gateways())->getDefaultGW(null, 'inet');
        if (
            empty($default['gateway']) ||
            ($newGateway !== '' && ($default['name'] ?? '') === $newGateway) ||
            self::isTunnel((string)($default['if'] ?? ''))
        ) {
            throw new RuntimeException('A native IPv4 WAN gateway must take precedence over Blank VPN & Proxy gateways.');
        }
    }

    private static function checkUnderlay(?string $endpoint = null, ?callable $routeInterface = null): void
    {
        $routeInterface ??= self::routeInterface(...);
        $default = $routeInterface('default');
        if ($default === '' || self::isTunnel($default)) {
            throw new RuntimeException('An active non-VPN IPv4 default route is needed for WireGuard transport.');
        }
        if ($endpoint !== null && $routeInterface($endpoint) !== $default) {
            throw new RuntimeException('The WireGuard endpoint must be reachable over the active underlying WAN route.');
        }
    }

    private static function isTunnel(string $device): bool
    {
        return preg_match('/^(wg|tun|tap|ovpn[cs]?|ipsec|gif|gre|lo)[0-9]/i', $device) === 1;
    }

    private static function key(string $key): string
    {
        $binary = base64_decode($key, true);
        if ($binary === false || strlen($binary) !== 32 || base64_encode($binary) !== $key || $binary === str_repeat("\0", 32)) {
            throw new RuntimeException('A WireGuard key is invalid.');
        }
        return $key;
    }

    private static function hostAddress(string $value, bool $ipv6): string
    {
        [$address, $prefix] = array_pad(explode('/', $value, 2), 2, '');
        $required = $ipv6 ? '128' : '32';
        if (
            !filter_var($address, FILTER_VALIDATE_IP, $ipv6 ? FILTER_FLAG_IPV6 : FILTER_FLAG_IPV4) ||
            ($prefix !== '' && $prefix !== $required)
        ) {
            throw new RuntimeException("A WireGuard tunnel requires a valid /{$required} host address.");
        }
        return inet_ntop(inet_pton($address)) . '/' . $required;
    }

    private static function allowedAddresses(string $address6): string
    {
        return $address6 === '' ? '0.0.0.0/0' : '0.0.0.0/0,::/0';
    }

    private static function owner(string $id): string
    {
        return 'bvpn_' . substr(hash('sha256', $id), 0, 20);
    }

    private static function instanceId(array $profile): string
    {
        $id = (string)($profile['instance'] ?? '');
        if (!self::uuid($id)) {
            throw new RuntimeException('The WireGuard instance identifier is invalid.');
        }
        return $id;
    }

    private static function uuid(string $value): bool
    {
        return preg_match('/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/D', $value) === 1;
    }
}
