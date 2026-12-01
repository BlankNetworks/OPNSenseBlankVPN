<?php

declare(strict_types=1);

namespace OPNsense\BlankVpn {
    class Policy
    {
        public static string $directory;
        public static function stateDirectory(): string { return self::$directory; }
    }
}

namespace {
    use OPNsense\BlankVpn\Operations;
    use OPNsense\BlankVpn\Policy;

    require __DIR__ . '/../src/opnsense/mvc/app/library/OPNsense/BlankVpn/Operations.php';
    Policy::$directory = sys_get_temp_dir() . '/blankvpn-lock-test-' . bin2hex(random_bytes(6));
    mkdir(Policy::$directory, 0700);
    $lockPath = Policy::$directory . '/operations.lock';
    $ready = Policy::$directory . '/held';
    $holder = proc_open([PHP_BINARY, '-r',
        '$lock=fopen($argv[1],"ce"); flock($lock,LOCK_EX); touch($argv[2]); usleep(400000);',
        $lockPath, $ready], [], $pipes);
    if (!is_resource($holder)) throw new \RuntimeException('Cannot start lock fixture.');
    try {
        $deadline = microtime(true) + 2;
        while (!file_exists($ready) && microtime(true) < $deadline) usleep(10000);
        if (!file_exists($ready)) throw new \RuntimeException('Lock holder did not start.');
        $start = microtime(true);
        if (Operations::exclusive(static fn () => true, true) !== null || microtime(true) - $start > 0.2) {
            throw new \RuntimeException('Background work must skip a busy configuration lock.');
        }
        if (Operations::exclusive(static fn () => 'saved') !== 'saved') {
            throw new \RuntimeException('Foreground work did not wait for the configuration lock.');
        }
        echo "Busy background work skips; foreground changes wait for the active operation.\n";
    } finally {
        proc_close($holder);
        @unlink($ready);
        @unlink($lockPath);
        @rmdir(Policy::$directory);
    }
}
