<?php
declare(strict_types=1);

// Apply an optional, site-wide supplement to the existing YouTube Multi-Path
// list. Keep local preferences separate from the upstream rules file.
use OPNsense\BlankVpn\{BlankVpn, GoogleRules, Operations, Policy, Resolver, SmartRouting, YouTubeRules};

if (PHP_SAPI !== 'cli' || trim((string)shell_exec('/usr/bin/id -u')) !== '0') {
    exit(77);
}
umask(0077);
ini_set('display_errors', '0');
require_once '/usr/local/etc/inc/config.inc';

function youtubeEdits(BlankVpn $model, bool $shared, bool $save): array
{
    $services = SmartRouting::services($model);
    $settings = Policy::effectiveRouting($model);
    $forward = SmartRouting::forwardServices($settings, $services);
    $youtube = $forward[YouTubeRules::ID] ?? [];
    if (empty($youtube['managed']) || empty($youtube['domains'])) {
        throw new DomainException('Assign the built-in YouTube list to a working tunnel first.');
    }
    $add = ['googleads.g.doubleclick.net', 'static.doubleclick.net', 'youtubeembeddedplayer.googleapis.com',
        'ade.googlesyndication.com', 'pagead2.googlesyndication.com'];
    $google = $services[GoogleRules::ID] ?? [];
    $exclude = [];
    if ($shared) {
        if (empty($google['managed']) || $google['profile'] !== SmartRouting::BYPASS) {
            throw new DomainException('The shared-host option requires the Google list on Bypass.');
        }
        // Google can reuse an HTTP/3 connection for requests to YouTube.
        // A learned /32 for the font host can override the negated YouTube
        // prefix in Bypass when a client still has a regional Google answer.
        $exclude = ['www.google.com', 'google.tt', 'google.ca', 'fonts.gstatic.com'];
        array_push($add, 'www.google.com', 'www.google.tt', 'www.google.ca',
            'suggestqueries.google.com', 'suggestqueries.l.google.com');
        // Keep an explicit assignment in another tunnel list intact. Removing
        // the duplicate Google Bypass entry lets that assignment work again.
        $fontsAssigned = false;
        foreach ($forward as $id => $list) {
            if ($id !== YouTubeRules::ID && in_array('fonts.gstatic.com', $list['domains'], true)) {
                $fontsAssigned = true;
                break;
            }
        }
        if (!$fontsAssigned) {
            $add[] = 'fonts.gstatic.com';
        }
        if (array_intersect($exclude, $google['include'] ?? [])) {
            throw new DomainException('An explicit Google inclusion conflicts with this change.');
        }
    }
    if (array_intersect($add, $youtube['exclude'] ?? [])) {
        throw new DomainException('An explicit YouTube exclusion conflicts with this change.');
    }
    $added = array_values(array_diff($add, $youtube['domains']));
    $removed = array_values(array_intersect($exclude, $google['domains'] ?? []));
    if (!$added && !$removed) {
        return ['reload' => false];
    }
    $bypass = SmartRouting::bypassServices($settings, $services);
    if ($removed) {
        $bypass[GoogleRules::ID]['domains'] = array_diff($google['domains'], $removed);
    }
    SmartRouting::checkOverlap($forward + $bypass, YouTubeRules::ID, $add, 'YouTube');
    $include = SmartRouting::managedEdits(implode(',', [...($youtube['include'] ?? []), ...$added]));
    $skip = SmartRouting::managedEdits(implode(',', [...($google['exclude'] ?? []), ...$removed]));
    echo 'YouTube includes added: ', implode(', ', $added), PHP_EOL;
    echo 'Google exclusions added: ', implode(', ', $removed), PHP_EOL;
    if ($save) {
        $model->services->service->getChild(YouTubeRules::ID)->include = implode(',', $include);
        if ($removed) {
            $model->services->service->getChild(GoogleRules::ID)->exclude = implode(',', $skip);
        }
    }
    return ['reload' => true, 'previous' => SmartRouting::table($youtube)];
}

try {
    if (!in_array($argv[1] ?? '', ['--check', '--apply'], true) ||
        !($argc === 2 || ($argc === 3 && $argv[2] === '--include-google'))) {
        throw new DomainException('Usage: youtube-routing.php --check|--apply [--include-google]');
    }
    Operations::exclusive(static function () use ($argv): void {
        $model = new BlankVpn();
        $shared = isset($argv[2]);
        if ($argv[1] === '--check') {
            youtubeEdits($model, $shared, false);
            echo "Check only. No changes saved.\n";
            return;
        }
        SmartRouting::snapshotLearned(Policy::effectiveRouting($model), SmartRouting::services($model));
        $cache = json_decode((string)@file_get_contents(Policy::STATE_DIR . '/learned-addresses.json'), true);
        if (!is_array($cache)) {
            throw new DomainException('Could not verify the learned-address snapshot. Check the installed SmartRouting version.');
        }
        Operations::change(static fn (BlankVpn $b): array => youtubeEdits($b, $shared, true),
            static function (BlankVpn $b, array $result) use ($cache): array {
                if (!$result['reload']) {
                    echo "Already configured.\n";
                    return [];
                }
                // An additive edit changes the PF table name. Keep previously
                // learned video destinations for devices with cached answers.
                $old = $result['previous'];
                $rows = SmartRouting::restorableLearned($cache, [$old], time())[$old] ?? [];
                $table = SmartRouting::table(SmartRouting::services($b)[YouTubeRules::ID]);
                foreach (array_chunk($rows, 128) as $batch) {
                    Resolver::command(['/sbin/pfctl', '-t', $table, '-T', 'add', ...$batch]);
                }
                SmartRouting::snapshotLearned(Policy::effectiveRouting($b), SmartRouting::services($b));
                echo 'Retained ', count($rows), " learned addresses.\n";
                return [];
            });
        echo "Saved. Use new connections to test the updated policy.\n";
    });
} catch (Throwable $error) {
    fwrite(STDERR, ($error instanceof DomainException ? $error->getMessage() :
        'YouTube update failed at ' . basename($error->getFile()) . ' line ' . $error->getLine()) . PHP_EOL);
    exit(1);
}
