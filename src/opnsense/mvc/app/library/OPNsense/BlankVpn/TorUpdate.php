<?php

declare(strict_types=1);

namespace OPNsense\BlankVpn;

use DomainException;
use RuntimeException;

/** Update only the Tor plugin and daemon from the configured OPNsense repository. */
final class TorUpdate
{
    private const PACKAGES = ['os-tor', 'tor'];
    private const STATE = 'tor-update.json';
    private const WORKER = '/usr/local/opnsense/scripts/OPNsense/BlankVpn/tor_update.php';

    public static function status(): array
    {
        $state = self::readState();
        $installed = self::versions(false);
        $available = is_array($state['available'] ?? null) ? $state['available'] : [];
        foreach ($available as $name => $version) {
            if (($installed[$name] ?? null) === $version) {
                unset($available[$name]);
            }
        }
        $running = in_array($state['phase'] ?? '', ['queued', 'running'], true);
        if ($running && time() - (int)($state['started'] ?? 0) > 600) {
            $running = false;
            $state['phase'] = 'failed';
            $state['message'] = 'The Tor update worker stopped. Check installed versions before retrying.';
        }
        return [
            'installed' => $installed, 'available' => $available,
            'running' => $running, 'phase' => $state['phase'] ?? 'idle',
            'message' => $state['message'] ?? 'Check the OPNsense repository for Tor updates.',
            'checkedAt' => $state['checkedAt'] ?? null,
        ];
    }

    public static function check(): array
    {
        return self::locked(static function (): array {
            self::assertIdle();
            if (!isset(self::versions(false)['os-tor']) || !is_executable('/usr/local/bin/tor')) {
                throw new DomainException('Install the os-tor plugin before checking Tor updates.');
            }
            self::command(['update', '-f', '-r', 'OPNsense'], 90);
            $installed = self::versions(false);
            $remote = self::versions(true);
            $plan = self::command(['upgrade', '-nU', '-r', 'OPNsense', ...self::PACKAGES], 45);
            $changes = self::safePlan($plan);
            $available = array_intersect_key($remote, array_fill_keys($changes, true));
            if (count($available) !== count($changes)) {
                throw new RuntimeException('The OPNsense Tor package versions could not be verified.');
            }
            self::writeState(['phase' => 'idle', 'checkedAt' => time(), 'installed' => $installed,
                'available' => $available, 'message' => $available === [] ? 'Tor components are up to date.' :
                    'A Tor component update is available. Installing it briefly interrupts Tor routes.']);
            return self::status();
        });
    }

    public static function enqueue(): array
    {
        return self::locked(static function (): array {
            self::assertIdle();
            $state = self::readState();
            if (empty($state['available']) || !is_array($state['available']) ||
                time() - (int)($state['checkedAt'] ?? 0) > 1800) {
                throw new DomainException('Check Tor updates again before installing.');
            }
            $job = bin2hex(random_bytes(16));
            self::writeState($state = array_replace($state, ['phase' => 'queued', 'job' => $job,
                'started' => time(), 'message' => 'Starting the Tor component update.']));
            $process = @proc_open(['/usr/sbin/daemon', '-f', '/usr/local/bin/php', self::WORKER, 'install', $job],
                [0 => ['file', '/dev/null', 'r'], 1 => ['file', '/dev/null', 'w'],
                    2 => ['file', '/dev/null', 'w']], $pipes, '/', self::environment());
            if (!is_resource($process) || proc_close($process) !== 0) {
                self::writeState(array_replace($state, ['phase' => 'failed',
                    'message' => 'The Tor update worker could not be started.']));
            }
            return self::status();
        });
    }

    public static function install(string $job): void
    {
        if (preg_match('/^[a-f0-9]{32}$/D', $job) !== 1) {
            return;
        }
        $state = self::locked(static function () use ($job): array {
            $state = self::readState();
            if (($state['job'] ?? '') !== $job || ($state['phase'] ?? '') !== 'queued') {
                return [];
            }
            self::writeState(array_replace($state, ['phase' => 'running', 'started' => time(),
                'message' => 'Verifying and installing Tor components.']));
            return $state;
        });
        if ($state === []) {
            return;
        }
        try {
            self::command(['update', '-f', '-r', 'OPNsense'], 90);
            $remote = self::versions(true);
            $plan = self::command(['upgrade', '-nU', '-r', 'OPNsense', ...self::PACKAGES], 45);
            $changes = self::safePlan($plan);
            $available = array_intersect_key($remote, array_fill_keys($changes, true));
            if ($available === [] || $available !== $state['available']) {
                throw new DomainException('The Tor package plan changed. Check for updates again.');
            }
            // The no-dependency, no-removal plan is checked again immediately before pkg runs.
            self::command(['upgrade', '-yU', '-r', 'OPNsense', ...self::PACKAGES], 180);
            $installed = self::versions(false);
            foreach ($available as $name => $version) {
                if (($installed[$name] ?? null) !== $version) {
                    throw new RuntimeException('The Tor package update did not install the expected version.');
                }
            }
            self::writeState(array_replace($state, ['phase' => 'succeeded', 'available' => [],
                'installed' => $installed, 'message' => 'Tor components updated. Refresh Tor status and check the connection.']));
        } catch (DomainException | RuntimeException $error) {
            self::writeState(array_replace($state, ['phase' => 'failed', 'message' => $error->getMessage()]));
        }
    }

    /** Return changed package names, rejecting every change outside the Tor pair. */
    public static function safePlan(string $plan): array
    {
        if (str_contains($plan, 'Your packages are up to date.')) {
            return [];
        }
        if (preg_match('/The following ([0-9]+) package\(s\) will be affected/', $plan, $count) !== 1 ||
            preg_match('/Installed packages to be (?:REMOVED|DOWNGRADED|REINSTALLED)|New packages to be INSTALLED/i', $plan)) {
            throw new DomainException('This Tor update would change other packages. Use OPNsense Firmware.');
        }
        preg_match_all('/^\s+(os-tor|tor):\s+[^\n]+ -> [^\n]+ \[OPNsense\]$/m', $plan, $matches);
        $names = array_values(array_unique($matches[1]));
        if ($names === [] || count($names) !== (int)$count[1]) {
            throw new DomainException('This Tor update would change other packages. Use OPNsense Firmware.');
        }
        return $names;
    }

    private static function versions(bool $remote): array
    {
        $versions = [];
        foreach (self::PACKAGES as $name) {
            $arguments = $remote ? ['rquery', '-r', 'OPNsense', '%v', $name] : ['query', '%v', $name];
            try {
                $version = trim(self::command($arguments, 8));
                if (preg_match('/^[A-Za-z0-9._,+-]{1,80}$/D', $version) === 1) {
                    $versions[$name] = $version;
                }
            } catch (RuntimeException) {
                // A missing package or temporarily unavailable catalog is shown as unknown.
            }
        }
        return $versions;
    }

    private static function command(array $arguments, int $timeout): string
    {
        $timer = is_executable('/usr/bin/timeout') ? '/usr/bin/timeout' : '/bin/timeout';
        $process = @proc_open([$timer, '-k', '5', (string)$timeout,
                '/usr/local/sbin/pkg', ...$arguments],
            [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['file', '/dev/null', 'w']],
            $pipes, '/', self::environment());
        if (!is_resource($process)) {
            throw new RuntimeException('The OPNsense Tor package manager could not start.');
        }
        $output = stream_get_contents($pipes[1], 65537);
        fclose($pipes[1]);
        if (proc_close($process) !== 0 || !is_string($output) || strlen($output) > 65536) {
            throw new RuntimeException('The OPNsense Tor package operation could not complete.');
        }
        return $output;
    }

    private static function environment(): array
    {
        return ['PATH' => '/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin', 'LC_ALL' => 'C'];
    }

    private static function readState(): array
    {
        $path = Policy::STATE_DIR . '/' . self::STATE;
        if (!file_exists($path) && !is_link($path)) {
            return [];
        }
        if (!is_file($path) || is_link($path) || ((@fileperms($path) ?: 0) & 0077) !== 0) {
            throw new RuntimeException('The private Tor update status file is unsafe.');
        }
        $state = json_decode((string)@file_get_contents($path), true);
        return is_array($state) ? $state : [];
    }

    private static function writeState(array $state): void
    {
        Policy::writeState(self::STATE, json_encode($state, JSON_THROW_ON_ERROR));
    }

    private static function locked(callable $callback): mixed
    {
        $path = Policy::stateDirectory() . '/tor-update.lock';
        if (is_link($path)) {
            throw new RuntimeException('The Tor update lock is unsafe.');
        }
        $file = @fopen($path, 'ce');
        if ($file === false) {
            throw new RuntimeException('The Tor update lock could not be opened.');
        }
        try {
            chmod($path, 0600);
            if (!flock($file, LOCK_EX | LOCK_NB)) {
                throw new DomainException('A Tor package operation is already running.');
            }
            return $callback();
        } finally {
            fclose($file);
        }
    }

    private static function assertIdle(): void
    {
        $state = self::readState();
        if (in_array($state['phase'] ?? '', ['queued', 'running'], true) &&
            time() - (int)($state['started'] ?? 0) <= 600) {
            throw new DomainException('A Tor component update is already running.');
        }
    }
}
