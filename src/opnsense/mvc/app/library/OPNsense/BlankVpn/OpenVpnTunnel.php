<?php

declare(strict_types=1);

namespace OPNsense\BlankVpn;

use OPNsense\Base\FieldTypes\InterfaceField;
use OPNsense\Base\FieldTypes\CertificateField;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\Interfaces\NetworkInterface;
use OPNsense\OpenVPN\OpenVPN;
use OPNsense\Routing\Gateways;
use RuntimeException;

/** Owns only the native OpenVPN objects created by Blank VPN & Proxy. */
final class OpenVpnTunnel
{
    public static function create(array $settings, string $name): array
    {
        $config = Config::getInstance()->object();
        $model = new OpenVPN();
        $used = [];
        foreach ($model->Instances->Instance->iterateItems() as $instance) {
            $used[(int)$instance->vpnid] = true;
        }
        foreach ($model->usedVPNIds() as $vpnid) $used[(int)$vpnid] = true;
        foreach ($config->interfaces->children() as $interface) {
            if (preg_match('/^ovpnc([0-9]+)$/D', (string)$interface->if, $match)) $used[(int)$match[1]] = true;
        }
        $unit = 1;
        while (isset($used[$unit])) ++$unit;
        $device = 'ovpnc' . $unit;
        $owner = 'bovpn_' . bin2hex(random_bytes(8));
        $caRef = self::trustEntry('ca', $settings['ca'], '', '', $owner);
        $certRef = '';
        if (($settings['cert'] ?? '') !== '') {
            $certRef = self::trustEntry('cert', $settings['cert'], $settings['key'], $caRef, $owner);
        }
        (new CertificateField())->resetStaticOptions();
        $model = new OpenVPN();
        $tlsId = '';
        if (($settings['tlsKey'] ?? '') !== '') {
            $tls = $model->StaticKeys->StaticKey->add();
            $tlsId = (string)$tls->getAttribute('uuid');
            $tls->mode = $settings['tlsMode'];
            $tls->key = trim($settings['tlsKey']);
            $tls->description = $owner;
        }
        $instance = $model->Instances->Instance->add();
        $instanceId = (string)$instance->getAttribute('uuid');
        $instance->vpnid = (string)$unit;
        $instance->enabled = '1';
        $instance->dev_type = 'tun';
        $instance->role = 'client';
        $instance->proto = $settings['proto'];
        $instance->remote = $settings['remoteList'];
        $instance->remote_cert_tls = '1';
        $instance->ca = $caRef;
        if ($certRef !== '') $instance->cert = $certRef;
        if ($tlsId !== '') {
            $instance->tls_key->setDisableCache('Y');
            $instance->tls_key->eventPostLoading();
            $instance->tls_key = $tlsId;
        }
        $instance->username = $settings['username'] ?? '';
        $instance->password = $settings['password'] ?? '';
        $instance->various_flags = 'route-noexec,route-nopull';
        $instance->register_dns = '0';
        $instance->keepalive_interval = (string)$settings['keepaliveInterval'];
        $instance->keepalive_timeout = (string)$settings['keepaliveTimeout'];
        $instance->description = $owner;
        if (($settings['auth'] ?? '') !== '') $instance->auth = $settings['auth'];
        if (($settings['cipher'] ?? '') !== '') $instance->{'data-ciphers-fallback'} = $settings['cipher'];
        if (($settings['dataCiphers'] ?? '') !== '') $instance->{'data-ciphers'} = str_replace(':', ',', $settings['dataCiphers']);
        if (($settings['verify'] ?? '') !== '') $instance->{'verify-x509-name'} = $settings['verify'];
        if (($settings['mtu'] ?? '') !== '') $instance->tun_mtu = $settings['mtu'];
        if (($settings['reneg'] ?? '') !== '') $instance->{'reneg-sec'} = $settings['reneg'];
        if (count($model->performValidation()) !== 0) {
            throw new RuntimeException('OPNsense rejected this OpenVPN client profile. Check the certificates, cipher, and server fields.');
        }
        $model->serializeToConfig();

        $interfaces = new NetworkInterface();
        $pending = $interfaces->get_if_todo();
        foreach ($pending as $change) {
            if (($change['pending']['if'] ?? '') === $device) throw new RuntimeException('An OPNsense interface change already uses this OpenVPN device.');
        }
        $number = 1;
        do { $logical = 'opt' . $number++; } while (isset($config->interfaces->$logical) || isset($pending[$logical]));
        $entry = $interfaces->interface->add($logical);
        $entry->if = $device;
        $entry->descr = $owner;
        $entry->enable = '1';
        $entry->lock = '1';
        $entry->gateway_interface = '1';
        $native = $config->interfaces->addChild($logical);
        foreach ($entry->toLegacy() as $key => $value) $native->$key = $value;
        (new InterfaceField())->resetStaticOptions();

        $gatewayName = strtoupper(str_replace('-', '_', $owner)) . '_4';
        $gateways = new Gateways();
        $previousDefault = $gateways->getDefaultGW(null, 'inet');
        if (empty($previousDefault['gateway']) || NativeVpn::tunnelDevice((string)($previousDefault['if'] ?? ''))) {
            throw new RuntimeException('An active non-VPN IPv4 default gateway is needed for OpenVPN transport.');
        }
        $gateway = $gateways->gateway_item->add();
        $gatewayId = (string)$gateway->getAttribute('uuid');
        $gateway->name = $gatewayName;
        $gateway->descr = 'Blank VPN & Proxy ' . $name;
        $gateway->interface = $logical;
        $gateway->ipprotocol = 'inet';
        $gateway->monitor_disable = '1';
        $gateway->monitor_noroute = '1';
        $gateway->priority = '255';
        if (count($gateways->performValidation()) !== 0) throw new RuntimeException('OPNsense rejected the OpenVPN gateway.');
        $gateways->serializeToConfig();
        $nextDefault = (new Gateways())->getDefaultGW(null, 'inet');
        if (($previousDefault['name'] ?? '') !== ($nextDefault['name'] ?? '') ||
            NativeVpn::tunnelDevice((string)($nextDefault['if'] ?? ''))) {
            throw new RuntimeException('The existing IPv4 default gateway must stay unchanged when adding OpenVPN.');
        }
        return compact('instanceId', 'caRef', 'certRef', 'tlsId', 'device', 'logical', 'gatewayId', 'gatewayName', 'owner');
    }

    private static function trustEntry(string $type, string $certificate, string $private, string $caRef, string $owner): string
    {
        $ref = bin2hex(random_bytes(16));
        $node = Config::getInstance()->object()->addChild($type);
        $node->addChild('refid', $ref);
        $node->addChild('descr', $owner);
        if ($caRef !== '') $node->addChild('caref', $caRef);
        $node->addChild('crt', base64_encode($certificate));
        if ($private !== '') $node->addChild('prv', base64_encode($private));
        return $ref;
    }

    public static function validateRemoval(array $route): void
    {
        $owner = (string)($route['managedOwner'] ?? '');
        $instanceId = (string)($route['managedInstance'] ?? '');
        $logical = (string)($route['logicalInterface'] ?? '');
        if (!preg_match('/^bovpn_[a-f0-9]{16}$/D', $owner) ||
            !preg_match('/^[a-f0-9-]{36}$/D', $instanceId) ||
            !preg_match('/^opt[1-9][0-9]*$/D', $logical) ||
            !preg_match('/^ovpnc[1-9][0-9]*$/D', (string)($route['interface'] ?? ''))) {
            throw new RuntimeException('The managed OpenVPN ownership record is invalid.');
        }
        $model = new OpenVPN();
        $instance = $model->getNodeByReference('Instances.Instance.' . $instanceId);
        $config = Config::getInstance()->object();
        $interface = $config->interfaces->$logical ?? null;
        $gateway = (new Gateways())->getNodeByReference('gateway_item.' . ($route['gatewayId'] ?? ''));
        if ($instance === null || $interface === null || $gateway === null ||
            (string)$instance->description !== $owner || (string)$instance->role !== 'client' ||
            (string)$instance->ca !== ($route['managedCa'] ?? '') ||
            (string)$instance->cert !== ($route['managedCert'] ?? '') ||
            (string)$instance->tls_key !== ($route['managedTlsKey'] ?? '') ||
            'ovpnc' . $instance->vpnid !== $route['interface'] ||
            (string)$interface->if !== $route['interface'] || (string)$interface->descr !== $owner ||
            (string)$gateway->interface !== $logical || (string)$gateway->name !== $route['gateway'] ||
            (string)$gateway->ipprotocol !== 'inet') {
            throw new RuntimeException('The managed OpenVPN objects changed in OPNsense. Review them before removing this server.');
        }
        foreach ($model->Instances->Instance->iterateItems() as $id => $other) {
            if ($id !== $instanceId && (
                (string)$other->ca === ($route['managedCa'] ?? '') ||
                ($route['managedCert'] ?? '') !== '' && (string)$other->cert === $route['managedCert'] ||
                ($route['managedTlsKey'] ?? '') !== '' && (string)$other->tls_key === $route['managedTlsKey']
            )) throw new RuntimeException('Another OPNsense OpenVPN client uses this certificate or TLS key.');
        }
        foreach ((new Gateways())->gatewayIterator() as $other) {
            if ($other['interface'] === $logical && $other['name'] !== $route['gateway']) {
                throw new RuntimeException('Another OPNsense gateway uses this OpenVPN interface.');
            }
        }
        foreach (['/opnsense/filter/rule', '/opnsense/nat/rule', '/opnsense/nat/outbound/rule',
            '/opnsense/staticroutes/route', '/opnsense/ifgroups/ifgroupentry', '/opnsense/bridges/bridged',
            '/opnsense/gateways/gateway_group/item', '/opnsense/gateways/gateway_group/item2',
            '/opnsense/gateways/gateway_group/item3', '/opnsense/gateways/gateway_group/item4',
            '/opnsense/gateways/gateway_group/item5', '/opnsense/OPNsense/Firewall/Filter/rules/rule',
            '/opnsense/OPNsense/Firewall/Filter/snatrules/rule', '/opnsense/OPNsense/Firewall/Filter/npt',
            '/opnsense/OPNsense/Firewall/Filter/onetoone'] as $path) {
            foreach ($config->xpath($path) ?: [] as $node) {
                $tokens = preg_split('/[,|\s]+/', (string)$node->interface . ',' . (string)$node->gateway . ',' . (string)$node->members);
                if (in_array($logical, $tokens, true) || in_array($route['gateway'], $tokens, true)) {
                    throw new RuntimeException('A native OPNsense rule still references this OpenVPN interface or gateway.');
                }
            }
        }
        foreach (['ca' => 'managedCa', 'cert' => 'managedCert'] as $type => $field) {
            if (($route[$field] ?? '') === '') continue;
            $found = false;
            foreach ($config->{$type} as $entry) {
                if ((string)$entry->refid === $route[$field] && (string)$entry->descr === $owner) $found = true;
            }
            if (!$found) throw new RuntimeException('The managed OpenVPN trust record changed in OPNsense.');
        }
        if (($route['managedTlsKey'] ?? '') !== '') {
            $tls = $model->getNodeByReference('StaticKeys.StaticKey.' . $route['managedTlsKey']);
            if ($tls === null || (string)$tls->description !== $owner) {
                throw new RuntimeException('The managed OpenVPN TLS key changed in OPNsense.');
            }
        }
    }

    public static function remove(array $route): void
    {
        self::validateRemoval($route);
        $model = new OpenVPN();
        $model->Instances->Instance->del($route['managedInstance']);
        if (($route['managedTlsKey'] ?? '') !== '') $model->StaticKeys->StaticKey->del($route['managedTlsKey']);
        if (count($model->performValidation()) !== 0) throw new RuntimeException('OPNsense rejected removal of the managed OpenVPN client.');
        $model->serializeToConfig();
        $gateways = new Gateways();
        $gateways->gateway_item->del($route['gatewayId']);
        if (count($gateways->performValidation()) !== 0) throw new RuntimeException('OPNsense rejected removal of the managed OpenVPN gateway.');
        $gateways->serializeToConfig();
        $config = Config::getInstance()->object();
        unset($config->interfaces->{$route['logicalInterface']});
        foreach (['ca' => 'managedCa', 'cert' => 'managedCert'] as $type => $field) {
            if (($route[$field] ?? '') === '') continue;
            $index = 0;
            foreach ($config->{$type} as $entry) {
                if ((string)$entry->refid === $route[$field]) {
                    unset($config->{$type}[$index]);
                    break;
                }
                ++$index;
            }
        }
        (new InterfaceField())->resetStaticOptions();
        (new CertificateField())->resetStaticOptions();
    }

    public static function apply(): void
    {
        if (trim((new Backend())->configdpRun('openvpn configure', [])) !== 'OK') {
            throw new RuntimeException('OPNsense could not apply the OpenVPN client configuration.');
        }
    }
}
