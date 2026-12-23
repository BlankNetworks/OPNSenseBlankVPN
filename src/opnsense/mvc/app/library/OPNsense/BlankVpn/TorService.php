<?php

declare(strict_types=1);

namespace OPNsense\BlankVpn;

use DomainException;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\Tor\ACLExitPolicy;
use OPNsense\Tor\ACLSocksPolicy;
use OPNsense\Tor\General;
use OPNsense\Tor\Relay;
use RuntimeException;

final class TorService
{
    public const ONION_VIRTUAL_NETWORK = '198.18.0.0/16';
    private const EXIT_COUNTRIES = ['at', 'be', 'ca', 'ch', 'de', 'dk', 'fi', 'fr', 'gb',
        'ie', 'is', 'it', 'jp', 'nl', 'no', 'se', 'sg', 'us'];

    public static function exitCountry(): string
    {
        $country = strtolower((string)(new BlankVpn())->tor->exitCountry);
        return in_array($country, self::EXIT_COUNTRIES, true) ? $country : '';
    }

    public static function installed(): bool
    {
        return class_exists(General::class) && class_exists(Relay::class) &&
            class_exists(ACLExitPolicy::class) && class_exists(ACLSocksPolicy::class) &&
            is_executable('/usr/local/bin/tor');
    }

    public static function clientEnabled(): bool
    {
        $node = ProxyCatalog::read()['nodes'][ProxyCatalog::torId()] ?? [];
        return ($node['provider'] ?? '') === 'tor' && empty($node['disabled']);
    }

    public static function choiceIncludesTor(BlankVpn $model, string $choice): bool
    {
        if ($choice === 'proxy-' . ProxyCatalog::torId()) {
            return true;
        }
        foreach (ProxyRuntime::routes($model) as $route) {
            if ($route['id'] === $choice && $route['node'] === ProxyCatalog::torId()) {
                return true;
            }
        }
        foreach (RouteGroups::all($model) as $group) {
            if ($group['id'] === $choice) {
                foreach ($group['members'] as $member) {
                    if (self::choiceIncludesTor($model, $member)) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    public static function hostConfig(): array
    {
        if (!self::installed()) {
            return ['enabled' => false];
        }
        $general = new General();
        $relay = new Relay();
        $enabled = (string)$general->enabled === '1' && (string)$relay->enabled === '1' &&
            (string)$relay->exitenabled === '1';
        return ['enabled' => $enabled, 'port' => (int)(string)$relay->port];
    }

    public static function status(): array
    {
        if (!self::installed()) {
            return ['installed' => false, 'clientEnabled' => false, 'hostEnabled' => false,
                'running' => false, 'message' => 'The os-tor service is unavailable. Check OPNsense Firmware → Plugins.'];
        }
        $general = new General();
        $relay = new Relay();
        $lan = self::lanEndpoint();
        $lanConfigured = self::lanConfigured($general);
        $tailnet = self::tailnetEndpoint((int)(string)$general->socks_listen_port);
        $running = str_contains((new Backend())->configdRun('tor status', false, 8), 'is running');
        $socksPort = (int)(string)$general->socks_listen_port;
        $localSocksReady = $running && self::socksReady('127.0.0.1', $socksPort);
        $lanSocksReady = $running && $lanConfigured && $lan['host'] !== '' &&
            self::socksReady($lan['host'], $socksPort);
        $control = $running ? self::controlStatus($general) : [];
        $exitCountry = self::exitCountry();
        return [
            'installed' => true, 'clientEnabled' => self::clientEnabled(),
            'hostEnabled' => (string)$relay->enabled === '1' && (string)$relay->exitenabled === '1',
            'running' => $running, 'socksPort' => $socksPort,
            'localSocksReady' => $localSocksReady,
            'orPort' => (int)(string)$relay->port, 'nickname' => (string)$relay->nick,
            'contact' => (string)$relay->contact_info, 'address' => (string)$relay->address,
            'bandwidth' => (int)(string)$relay->bandwithrate,
            'bootstrapProgress' => $control['bootstrapProgress'] ?? null,
            'orReachable' => $control['orReachable'] ?? null,
            'circuitEstablished' => $control['circuitEstablished'] ?? null,
            'exitCountry' => $exitCountry,
            'exitCountryApplied' => $running ? self::activeExitCountry($general) === $exitCountry : false,
            'lanSocksConfigured' => $lanConfigured,
            'lanSocksEnabled' => $lanSocksReady,
            'lanSocksHost' => $lan['host'], 'lanSocksNetwork' => $lan['network'],
            'lanSocksPort' => (int)(string)$general->socks_listen_port,
            'lanLinkUp' => $lan['linkUp'],
            'tailnetSocksEnabled' => self::clientEnabled() && $localSocksReady && $tailnet['enabled'],
            'tailnetSocksConflict' => $tailnet['conflict'],
            'tailnetSocksHost' => $tailnet['host'], 'tailnetSocksPort' => 19050
        ];
    }

    private static function lanEndpoint(): array
    {
        $lan = Config::getInstance()->object()->interfaces->lan ?? null;
        $host = (string)($lan->ipaddr ?? '');
        $prefix = (int)($lan->subnet ?? 0);
        if (!filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) || $prefix < 8 || $prefix > 30) {
            return ['host' => '', 'network' => '', 'linkUp' => null];
        }
        $mask = (0xffffffff << (32 - $prefix)) & 0xffffffff;
        $interface = (string)($lan->if ?? '');
        $details = preg_match('/^[a-zA-Z0-9_.-]{1,16}$/D', $interface) === 1
            ? self::shortCommand(['/sbin/ifconfig', $interface]) : null;
        $linkUp = is_string($details) && str_contains($details, 'status: active') ? true :
            (is_string($details) && str_contains($details, 'status: no carrier') ? false : null);
        return ['host' => $host, 'network' => long2ip((int)ip2long($host) & $mask) . '/' . $prefix,
            'linkUp' => $linkUp];
    }

    private static function lanConfigured(General $general): bool
    {
        return in_array('lan', explode(',', (string)$general->socks_listen_ip), true);
    }

    private static function tailnetEndpoint(int $socksPort): array
    {
        $result = ['enabled' => false, 'host' => '', 'conflict' => false];
        if (!is_executable('/usr/local/bin/tailscale')) {
            return $result;
        }
        $ip = trim(self::shortCommand(['/usr/local/bin/tailscale', 'ip', '-4']) ?? '');
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            $result['host'] = $ip;
        }
        $raw = self::shortCommand(['/usr/local/bin/tailscale', 'serve', 'status', '--json']);
        $status = is_string($raw) ? json_decode($raw, true) : null;
        $entry = is_array($status) ? ($status['TCP']['19050'] ?? null) : null;
        $target = is_array($entry) ? ($entry['TCPForward'] ?? '') : '';
        $public = is_array($status) && !empty($status['AllowFunnel']['19050']);
        $result['enabled'] = $result['host'] !== '' && $socksPort > 0 &&
            $target === '127.0.0.1:' . $socksPort && !$public;
        $result['conflict'] = $public || ($entry !== null && $target !== '127.0.0.1:' . $socksPort);
        return $result;
    }

    private static function shortCommand(array $command, int $seconds = 4): ?string
    {
        $pipes = [];
        $process = @proc_open(['/bin/timeout', (string)$seconds, ...$command],
            [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['file', '/dev/null', 'w']],
            $pipes);
        if (!is_resource($process)) {
            return null;
        }
        $output = stream_get_contents($pipes[1], 8192);
        fclose($pipes[1]);
        return proc_close($process) === 0 && is_string($output) ? $output : null;
    }

    /** A TCP accept alone can be another service; require Tor's SOCKS5 greeting. */
    private static function socksReady(string $host, int $port): bool
    {
        if (!filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) || $port < 1 || $port > 65535) {
            return false;
        }
        $socket = @stream_socket_client('tcp://' . $host . ':' . $port, $errno, $error, 0.75);
        if ($socket === false) {
            return false;
        }
        try {
            stream_set_timeout($socket, 0, 750000);
            if (@fwrite($socket, "\x05\x01\x00") !== 3) {
                return false;
            }
            $reply = '';
            while (strlen($reply) < 2) {
                $part = fread($socket, 2 - strlen($reply));
                if ($part === false || $part === '') {
                    return false;
                }
                $reply .= $part;
            }
            return $reply === "\x05\x00";
        } finally {
            fclose($socket);
        }
    }

    private static function configureLanAccess(bool $enabled, General $general, BlankVpn $model,
        ACLSocksPolicy $policy): void
    {
        $listeners = array_filter(explode(',', (string)$general->socks_listen_ip));
        if (array_diff($listeners, ['lan']) !== []) {
            throw new DomainException('Tor listens on another interface. Review Services → Tor → General before changing Tor access.');
        }
        $lan = self::lanEndpoint();
        if ($enabled && $lan['network'] === '') {
            throw new DomainException('Configure a static IPv4 address and subnet for the OPNsense LAN interface first.');
        }
        $oldId = (string)$model->tor->lanSocksPolicyId;
        if ($oldId !== '') {
            foreach ($policy->policy->iterateItems() as $id => $row) {
                if ((string)$id === $oldId) {
                    $policy->policy->del($oldId);
                    break;
                }
            }
        }
        $model->tor->lanSocksPolicyId = '';
        $model->tor->lanSocksNetwork = '';
        if ($enabled) {
            $row = $policy->policy->add();
            $row->enabled = '1';
            $row->type = 'v4';
            $row->network = $lan['network'];
            $row->action = 'accept';
            $model->tor->lanSocksPolicyId = (string)$row->getAttribute('uuid');
            $model->tor->lanSocksNetwork = $lan['network'];
        }
        $general->socks_listen_ip = $enabled ? 'lan' : '';
    }

    private static function reconcileTailnetAccess(bool $enabled, int $socksPort, bool $required = false): void
    {
        if (!is_executable('/usr/local/bin/tailscale')) {
            return;
        }
        $raw = self::shortCommand(['/usr/local/bin/tailscale', 'serve', 'status', '--json']);
        $status = is_string($raw) ? json_decode($raw, true) : null;
        if (!is_array($status)) {
            if ($required) {
                throw new RuntimeException('Could not read Tailscale Serve before disabling Tor.');
            }
            return;
        }
        $plan = self::tailnetAccessPlan($status, $enabled, $socksPort);
        if ($plan === 'public') {
            if ($required) {
                throw new DomainException('Tailscale Funnel exposes port 19050 publicly. Disable Funnel for this port before changing Tor access.');
            }
            syslog(LOG_WARNING, 'Blank VPN will not configure Tor SOCKS on public Tailscale Funnel port 19050.');
            return;
        }
        if ($plan === 'off') {
            if (self::shortCommand(['/usr/local/bin/tailscale', 'serve', '--tcp=19050', 'off'], 10) === null && $required) {
                throw new RuntimeException('Could not close Tailscale Tor SOCKS access. Tor remains enabled.');
            }
            return;
        }
        if ($plan === 'none') {
            return;
        }
        if ($plan === 'conflict') {
            syslog(LOG_WARNING, 'Blank VPN Tor tailnet port 19050 is assigned to another service.');
            return;
        }
        $ip = trim(self::shortCommand(['/usr/local/bin/tailscale', 'ip', '-4']) ?? '');
        if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            return; // Tailscale is not connected. Maintenance retries after it reconnects.
        }
        if (self::shortCommand(['/usr/local/bin/tailscale', 'serve', '--bg', '--tcp=19050',
            'tcp://127.0.0.1:' . $socksPort], 10) === null) {
            syslog(LOG_WARNING, 'Blank VPN could not enable tailnet-only Tor SOCKS access.');
        }
    }

    public static function tailnetAccessPlan(array $status, bool $enabled, int $socksPort): string
    {
        $entry = $status['TCP']['19050'] ?? null;
        $target = is_array($entry) ? ($entry['TCPForward'] ?? '') : '';
        $owned = $target === '127.0.0.1:' . $socksPort;
        if (!empty($status['AllowFunnel']['19050']) && ($enabled || $owned)) {
            return 'public';
        }
        if (!$enabled) {
            return $owned ? 'off' : 'none';
        }
        if ($entry !== null) {
            return $owned ? 'none' : 'conflict';
        }
        return 'on';
    }

    private static function controlStatus(General $general): array
    {
        $port = (int)(string)$general->control_port;
        $password = (string)$general->control_port_password;
        if ($port < 1 || $port > 65535 || $password === '') {
            return [];
        }
        $socket = @stream_socket_client('tcp://127.0.0.1:' . $port, $errno, $error, 2);
        if ($socket === false) {
            return [];
        }
        try {
            stream_set_timeout($socket, 2);
            fwrite($socket, 'AUTHENTICATE ' . json_encode($password, JSON_THROW_ON_ERROR) . "\r\n");
            if (!str_starts_with((string)fgets($socket), '250 ')) {
                return [];
            }
            fwrite($socket, "GETINFO status/bootstrap-phase status/reachability-succeeded/or status/circuit-established\r\n");
            $result = [];
            for ($lineNumber = 0; $lineNumber < 8; $lineNumber++) {
                $line = fgets($socket, 4096);
                if ($line === false || str_starts_with($line, '250 ')) {
                    break;
                }
                if (str_starts_with($line, '250-status/bootstrap-phase=') &&
                    preg_match('/\bPROGRESS=(\d{1,3})\b/', $line, $match) === 1) {
                    $result['bootstrapProgress'] = min(100, (int)$match[1]);
                }
                if (preg_match('/^250-status\/reachability-succeeded\/or=([01])\r?\n$/', $line, $match) === 1) {
                    $result['orReachable'] = $match[1] === '1';
                }
                if (preg_match('/^250-status\/circuit-established=([01])\r?\n$/', $line, $match) === 1) {
                    $result['circuitEstablished'] = $match[1] === '1';
                }
            }
            return $result;
        } finally {
            fclose($socket);
        }
    }

    public static function setClient(bool $enabled, string $exitCountry = ''): array
    {
        self::requirePlugin();
        $exitCountry = strtolower($exitCountry);
        if ($exitCountry !== '' && !in_array($exitCountry, self::EXIT_COUNTRIES, true)) {
            throw new DomainException('Choose a listed Tor exit country or Automatic.');
        }
        if (!$enabled && self::routeInUse()) {
            throw new DomainException('Remove Tor from saved routing rules and Group Lists before disabling it.');
        }
        $general = new General();
        $host = self::hostConfig()['enabled'];
        $port = (int)(string)$general->socks_listen_port;
        if ($port < 1 || $port > 65535) {
            $port = 9050;
            $general->socks_listen_port = (string)$port;
        }
        if ($enabled && is_executable('/usr/local/bin/tailscale')) {
            $raw = self::shortCommand(['/usr/local/bin/tailscale', 'serve', 'status', '--json']);
            $serve = is_string($raw) ? json_decode($raw, true) : null;
            if (is_array($serve) && self::tailnetAccessPlan($serve, true, $port) === 'public') {
                throw new DomainException('Tailscale Funnel exposes port 19050 publicly. Disable Funnel for this port before enabling Tor.');
            }
        }
        $model = new BlankVpn();
        $policy = self::loopbackSocksPolicy();
        self::configureLanAccess($enabled, $general, $model, $policy);
        if (!$enabled) {
            self::reconcileTailnetAccess(false, $port, true);
        }
        $general->enabled = $enabled || $host ? '1' : '0';
        // Tor's DNSPort maps .onion names to temporary addresses that its SOCKS
        // listener can translate back. Routed devices cannot send hostnames
        // directly to SOCKS, so their DNS listener must use this mapping.
        $general->enable_transparent = $enabled ? '1' : '0';
        if ($enabled) {
            $general->transparent_dns = (string)Resolver::TOR_ONION_DNS_PORT;
            $general->transparent_ip_pool = self::ONION_VIRTUAL_NETWORK;
            $general->dns_map_hosts = '1';
        }
        self::prepareGeneral($general);
        self::ensureControlKey($general);
        self::saveModels($general, socksPolicy: $policy, blankVpn: $model);
        self::saveExitCountry($exitCountry);
        self::apply($enabled || $host);
        ProxyCatalog::setManagedTor($enabled, $port);
        if ($enabled) {
            self::reconcileExitCountry(true);
            self::reconcileTailnetAccess(true, $port);
        }
        Operations::sync(new BlankVpn());
        return self::status();
    }

    public static function setHost(bool $enabled, string $nickname = '', string $contact = '',
        string $address = '', int $port = 9001, int $bandwidth = 2048): array
    {
        self::requirePlugin();
        $relay = new Relay();
        $general = new General();
        $policy = null;
        if ($enabled) {
            if (preg_match('/^[A-Za-z0-9]{1,19}$/D', $nickname) !== 1 ||
                !filter_var($contact, FILTER_VALIDATE_EMAIL) ||
                !filter_var($address, FILTER_VALIDATE_IP,
                    FILTER_FLAG_IPV4 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) ||
                $port < 1 || $port > 65535 || $bandwidth < 1250 || $bandwidth > 1000000) {
                throw new DomainException('Enter a nickname, contact email, public IPv4 address, relay port and bandwidth of at least 1250 KB/s.');
            }
            $policy = self::restrictedExitPolicy();
            $relay->nick = $nickname;
            $relay->contact_info = $contact;
            $relay->address = $address;
            $relay->port = (string)$port;
            $relay->bandwithrate = (string)$bandwidth;
            $relay->bandwithburst = (string)$bandwidth;
            $relay->publish = '1';
            $relay->relay = '0';
            $relay->exitipv6 = '0';
            $relay->exitrejectprivateip = '1';
            $relay->exitrejectlocalif = '1';
        }
        $relay->enabled = $enabled ? '1' : '0';
        $relay->exitenabled = $enabled ? '1' : '0';
        $client = self::clientEnabled();
        $general->enabled = $client || $enabled ? '1' : '0';
        self::prepareGeneral($general);
        self::ensureControlKey($general);
        self::saveModels($general, $relay, $policy, self::loopbackSocksPolicy());
        self::apply($client || $enabled);
        if ($client) {
            self::reconcileExitCountry(true);
        }
        Operations::sync(new BlankVpn());
        return self::status();
    }

    public static function checkConnection(): array
    {
        self::requirePlugin();
        if (!self::clientEnabled()) {
            throw new DomainException('Enable Tor routing before checking its connection.');
        }
        $general = new General();
        $running = str_contains((new Backend())->configdRun('tor status', false, 8), 'is running');
        if (!$running) {
            return ['connected' => false, 'message' => 'The Tor service is stopped. Refresh Tor status; maintenance will try to start it.'];
        }
        $control = self::controlStatus($general);
        if (isset($control['bootstrapProgress']) && $control['bootstrapProgress'] < 100) {
            return ['connected' => false, 'message' => 'Tor is bootstrapping (' . $control['bootstrapProgress'] . '%). Try again when it reaches 100%.'];
        }
        // A fresh SOCKS identity asks Tor for a separate circuit if its first
        // path or the check site stalls. Tor itself replaces failed circuits.
        $result = self::torProjectCheck((int)(string)$general->socks_listen_port, false);
        if ($result === null) {
            $result = self::torProjectCheck((int)(string)$general->socks_listen_port, true);
        }
        if ($result === null) {
            return ['connected' => false, 'message' => !empty($control['circuitEstablished'])
                ? 'Tor has a circuit, but the Tor Project exit check did not confirm an exit. Retry or test a Tor-only site.'
                : 'Tor has not established a working circuit yet. Check its bootstrap status and service log.'];
        }
        $country = self::exitIpCountry((string)$result['IP']);
        $preferred = self::exitCountry();
        return ['connected' => true, 'exitIp' => $result['IP'], 'exitCountry' => $country,
            'matchesPreference' => $preferred === '' || $country === '' ? null : $country === $preferred,
            'message' => 'Tor connection confirmed.'];
    }

    private static function torProjectCheck(int $port, bool $isolated): ?array
    {
        if ($port < 1 || $port > 65535) {
            return null;
        }
        $curl = curl_init('https://check.torproject.org/api/ip');
        if ($curl === false) {
            return null;
        }
        $options = [
            CURLOPT_PROXY => 'socks5h://127.0.0.1:' . $port,
            CURLOPT_NOPROXY => '', CURLOPT_RETURNTRANSFER => true,
            CURLOPT_PROTOCOLS_STR => 'https', CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_SSL_VERIFYPEER => true, CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_FRESH_CONNECT => true,
            CURLOPT_CONNECTTIMEOUT_MS => 8000, CURLOPT_TIMEOUT_MS => 19000,
        ];
        if ($isolated) {
            $options[CURLOPT_PROXYUSERPWD] = 'blankvpn-check-' . bin2hex(random_bytes(8)) . ':unused';
        }
        try {
            if (!curl_setopt_array($curl, $options)) {
                return null;
            }
            $body = curl_exec($curl);
            $code = (int)curl_getinfo($curl, CURLINFO_RESPONSE_CODE);
        } finally {
            curl_close($curl);
        }
        $result = is_string($body) && strlen($body) <= 4096 && $code === 200 ? json_decode($body, true) : null;
        return is_array($result) && ($result['IsTor'] ?? null) === true &&
            filter_var($result['IP'] ?? '', FILTER_VALIDATE_IP) ? $result : null;
    }

    private static function routeInUse(): bool
    {
        $model = new BlankVpn();
        $torId = ProxyCatalog::torId();
        $choices = ['proxy-' . $torId];
        foreach (ProxyRuntime::routes($model) as $route) {
            if ($route['node'] === $torId) {
                $choices[] = $route['id'];
            }
        }
        foreach (RouteGroups::all($model) as $group) {
            if (array_intersect($choices, $group['members']) !== []) {
                $choices[] = $group['id'];
            }
        }
        $settings = Policy::settings($model);
        if (array_intersect($choices, [$settings['networkProfile'], $settings['networkBackupProfile'],
            $settings['tailnetNetworkProfile'], $settings['tailnetNetworkBackupProfile']]) !== []) {
            return true;
        }
        foreach (Policy::assignments($model) as $assignment) {
            if (array_intersect($choices, [$assignment['profile'], $assignment['backup']]) !== []) {
                return true;
            }
        }
        foreach (SmartRouting::services($model) as $service) {
            if (in_array($service['profile'], $choices, true)) {
                return true;
            }
        }
        return false;
    }

    private static function saveExitCountry(string $country): void
    {
        $model = new BlankVpn();
        $model->tor->exitCountry = $country;
        if ($model->performValidation()->count() !== 0) {
            throw new DomainException('OPNsense rejected the Tor exit preference.');
        }
        $config = Config::getInstance();
        $config->lock();
        try {
            $model->serializeToConfig();
            $config->save(['description' => 'Blank VPN & Proxy Tor exit preference changed']);
        } finally {
            $config->unlock();
        }
    }

    private static function controlReply(General $general, string $command): ?array
    {
        $port = (int)(string)$general->control_port;
        $password = (string)$general->control_port_password;
        if ($port < 1 || $port > 65535 || $password === '') {
            return null;
        }
        $socket = @stream_socket_client('tcp://127.0.0.1:' . $port, $errno, $error, 2);
        if ($socket === false) {
            return null;
        }
        try {
            stream_set_timeout($socket, 2);
            fwrite($socket, 'AUTHENTICATE ' . json_encode($password, JSON_THROW_ON_ERROR) . "\r\n");
            if (trim((string)fgets($socket)) !== '250 OK') {
                return null;
            }
            fwrite($socket, $command . "\r\n");
            $reply = [];
            for ($i = 0; $i < 12; $i++) {
                $line = fgets($socket, 1024);
                if ($line === false) {
                    return null;
                }
                $reply[] = trim($line);
                if (preg_match('/^\d{3} /', $line) === 1) {
                    return $reply;
                }
            }
            return null;
        } finally {
            fclose($socket);
        }
    }

    private static function activeExitCountry(General $general): ?string
    {
        $reply = self::controlReply($general, 'GETCONF ExitNodes');
        if ($reply === null || !str_starts_with((string)end($reply), '250 ')) {
            return null;
        }
        foreach ($reply as $line) {
            if (preg_match('/^250(?:-| )ExitNodes=\{([a-z]{2})\}$/i', $line, $match) === 1) {
                return strtolower($match[1]);
            }
        }
        return '';
    }

    private static function exitIpCountry(string $ip): string
    {
        $reply = self::controlReply(new General(), 'GETINFO ip-to-country/' . $ip);
        if ($reply === null) {
            return '';
        }
        foreach ($reply as $line) {
            if (preg_match('/^250(?:-| )ip-to-country\/[^=]+=([a-z]{2})$/i', $line, $match) === 1) {
                return strtolower($match[1]);
            }
        }
        return '';
    }

    public static function reconcileExitCountry(bool $required = false): void
    {
        if (!self::installed() || !self::clientEnabled()) {
            return;
        }
        $general = new General();
        $expected = self::exitCountry();
        $active = self::activeExitCountry($general);
        if ($active === $expected) {
            return;
        }
        if ($active === null && !$required) {
            return; // Tor may still be bootstrapping after a service restart.
        }
        $command = $expected === '' ? 'RESETCONF ExitNodes' : 'SETCONF ExitNodes={' . $expected . '}';
        $reply = self::controlReply($general, $command);
        if ($reply === null || end($reply) !== '250 OK' || self::activeExitCountry($general) !== $expected) {
            if ($required) {
                throw new RuntimeException('Tor could not apply the exit country preference. Check its control port.');
            }
            syslog(LOG_WARNING, 'Blank VPN could not restore the Tor exit country preference.');
            return;
        }
        self::controlReply($general, 'SIGNAL NEWNYM');
    }

    public static function reconcileAccess(): void
    {
        if (!self::installed()) {
            return;
        }
        $general = new General();
        $enabled = self::clientEnabled();
        $model = new BlankVpn();
        $lan = self::lanEndpoint();
        $configured = self::lanConfigured($general);
        if ($enabled && $lan['network'] !== '' &&
            (!$configured || (string)$model->tor->lanSocksNetwork !== $lan['network'])) {
            $policy = self::loopbackSocksPolicy();
            self::configureLanAccess(true, $general, $model, $policy);
            self::saveModels($general, socksPolicy: $policy, blankVpn: $model);
            self::apply(true);
            self::reconcileExitCountry();
            $general = new General();
            $configured = self::lanConfigured($general);
        }
        $port = (int)(string)$general->socks_listen_port;
        $backend = new Backend();
        $running = str_contains($backend->configdRun('tor status', false, 8), 'is running');
        $listenerFailed = $running && (!self::socksReady('127.0.0.1', $port) ||
            ($enabled && $configured && $lan['host'] !== '' && !self::socksReady($lan['host'], $port)));
        $restartFile = Policy::STATE_DIR . '/tor-last-restart-at';
        $lastRestart = (int)@file_get_contents($restartFile, false, null, 0, 32);
        if (($enabled || self::hostConfig()['enabled']) && time() - $lastRestart >= 300 &&
            (!$running || $listenerFailed)) {
            Policy::writeState('tor-last-restart-at', (string)time());
            $backend->configdRun($running ? 'tor restart' : 'tor start', false, 20);
            $running = str_contains($backend->configdRun('tor status', false, 8), 'is running');
            if (!$running || !self::socksReady('127.0.0.1', $port) ||
                ($enabled && $configured && $lan['host'] !== '' && !self::socksReady($lan['host'], $port))) {
                syslog(LOG_WARNING, 'Blank VPN could not restore the enabled Tor SOCKS listeners.');
            }
        }
        self::reconcileTailnetAccess($enabled, $port);
    }

    private static function requirePlugin(): void
    {
        if (!self::installed()) {
            throw new DomainException('The os-tor service is unavailable. Check OPNsense Firmware → Plugins.');
        }
    }

    private static function ensureControlKey(General $general): void
    {
        if ((string)$general->control_port_password !== '' && (string)$general->control_port_password_hashed !== '') {
            return;
        }
        $keys = json_decode((new Backend())->configdRun('tor genkey', false, 10), true);
        if (!is_array($keys) || empty($keys['control_password']) || empty($keys['hashed_control_password'])) {
            throw new RuntimeException('OPNsense could not create the Tor control key.');
        }
        $general->control_port_password = $keys['control_password'];
        $general->control_port_password_hashed = $keys['hashed_control_password'];
    }

    private static function prepareGeneral(General $general): void
    {
        // os-tor 1.10 declares "notifications" as the default for these fields,
        // but its option list accepts "notice". A fresh model cannot save as-is.
        foreach (['logfilelevel', 'sysloglevel'] as $field) {
            if (!in_array((string)$general->$field, ['err', 'warn', 'notice', 'info', 'debug'], true)) {
                $general->$field = 'notice';
            }
        }
    }

    private static function restrictedExitPolicy(): ACLExitPolicy
    {
        $policy = new ACLExitPolicy();
        $rows = iterator_to_array($policy->policy->iterateItems());
        foreach ($rows as $row) {
            $fields = Policy::fields($row);
            if (($fields['enabled'] ?? '') !== '1') {
                continue;
            }
            if (($fields['action'] ?? '') !== 'accept' || ($fields['network'] ?? '') !== 'any' ||
                !in_array((int)($fields['startport'] ?? 0), [80, 443], true) ||
                ($fields['type'] ?? '') !== 'v4' ||
                !in_array((string)($fields['endport'] ?? ''), ['', (string)($fields['startport'] ?? '')], true)) {
                throw new DomainException('Review existing Tor exit policies in OPNsense before hosting. Blank VPN permits only ports 80 and 443.');
            }
        }
        foreach ([80, 443] as $port) {
            $present = false;
            foreach ($rows as $row) {
                $fields = Policy::fields($row);
                $present = $present || ($fields['enabled'] ?? '') === '1' && ($fields['action'] ?? '') === 'accept' &&
                    ($fields['network'] ?? '') === 'any' && (int)($fields['startport'] ?? 0) === $port;
            }
            if (!$present) {
                $row = $policy->policy->add();
                $row->enabled = '1';
                $row->type = 'v4';
                $row->network = 'any';
                $row->startport = (string)$port;
                $row->action = 'accept';
            }
        }
        return $policy;
    }

    private static function loopbackSocksPolicy(): ACLSocksPolicy
    {
        $policy = new ACLSocksPolicy();
        $rows = iterator_to_array($policy->policy->iterateItems());
        foreach (['v4' => '127.0.0.1/32', 'v6' => '::1/128'] as $type => $network) {
            $present = false;
            foreach ($rows as $row) {
                $fields = Policy::fields($row);
                $present = $present || ($fields['enabled'] ?? '') === '1' &&
                    ($fields['type'] ?? '') === $type && ($fields['network'] ?? '') === $network &&
                    ($fields['action'] ?? '') === 'accept';
            }
            if (!$present) {
                $row = $policy->policy->add();
                $row->enabled = '1';
                $row->type = $type;
                $row->network = $network;
                $row->action = 'accept';
            }
        }
        return $policy;
    }

    private static function saveModels(General $general, ?Relay $relay = null, ?ACLExitPolicy $policy = null,
        ?ACLSocksPolicy $socksPolicy = null, ?BlankVpn $blankVpn = null): void
    {
        foreach ([$general, $relay, $policy, $socksPolicy, $blankVpn] as $model) {
            if ($model !== null && $model->performValidation()->count() !== 0) {
                throw new DomainException('OPNsense rejected the Tor settings.');
            }
        }
        $config = Config::getInstance();
        $config->lock();
        try {
            $general->serializeToConfig();
            $relay?->serializeToConfig();
            $policy?->serializeToConfig();
            $socksPolicy?->serializeToConfig();
            $blankVpn?->serializeToConfig();
            $config->save(['description' => 'Blank VPN & Proxy Tor settings changed']);
        } finally {
            $config->unlock();
        }
    }

    private static function apply(bool $running): void
    {
        $backend = new Backend();
        $backend->configdRun('tor stop', false, 20);
        $backend->configdRun('template reload OPNsense/Tor', false, 20);
        if ($running) {
            $backend->configdRun('tor start', false, 20);
            if (!str_contains($backend->configdRun('tor status', false, 8), 'is running')) {
                throw new RuntimeException('The OPNsense Tor service did not start. Check the Tor service log.');
            }
        }
    }
}
