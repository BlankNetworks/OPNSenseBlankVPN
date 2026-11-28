<?php

declare(strict_types=1);

namespace OPNsense\Base {
    class UserException extends \RuntimeException {}

    class ApiControllerBase
    {
        protected object $request;
        protected object $response;

        public function __construct(private string $scheme, private bool $post = false,
            private string $user = 'admin', private bool $external = false)
        {
            $this->request = new class($scheme, $post) {
                public function __construct(private string $scheme, private bool $post) {}
                public function getScheme(): string { return $this->scheme; }
                public function isPost(): bool { return $this->post; }
                public function getPost(string $name): ?string { return null; }
            };
            $this->response = new class {
                public function setHeader(string $name, string $value): void {}
            };
        }

        public function getUserName(): string { return $this->user; }
        protected function isExternalClient(): bool { return $this->external; }
        protected function throwReadOnly(): void
        {
            if ($this->user === 'readonly') throw new UserException('Read-only WebGUI session.');
        }
    }
}

namespace OPNsense\Core {
    class Config
    {
        public static bool $noRoot = false;
        public static function getInstance(): self { return new self(); }
        public function object(): object
        {
            return (object)['system' => (object)['webgui' => self::$noRoot
                ? (object)['noroot' => '1'] : (object)[]]];
        }
    }
}

namespace OPNsense\BlankVpn {
    class Policy
    {
        public static function stateDirectory(): string { return sys_get_temp_dir(); }
    }
    class Operations
    {
        public static function exclusive(callable $operation): mixed { return $operation(); }
    }
    class ProxyCores
    {
        public static int $refreshes = 0;
        public static function refresh(): void { self::$refreshes++; }
        public static function status(): array { return ['cores' => [['id' => 'mihomo', 'version' => '1.19.34']]]; }
    }
}

namespace {
    use OPNsense\BlankVpn\Api\CoreController;
    use OPNsense\BlankVpn\ProxyCores;
    use OPNsense\Core\Config;

    require __DIR__ . '/../src/opnsense/mvc/app/controllers/OPNsense/BlankVpn/Api/CoreController.php';

    $status = (new CoreController('https'))->statusAction();
    if (!$status['ok'] || $status['cores'][0]['id'] !== 'mihomo') {
        throw new \RuntimeException('HTTPS core status must show installed cores without the optional POSIX extension.');
    }
    $checked = (new CoreController('https', true))->checkAction();
    if (!$checked['ok'] || ProxyCores::$refreshes !== 1) {
        throw new \RuntimeException('HTTPS core checks must refresh and return installed versions.');
    }
    foreach ([
        new CoreController('http', true), new CoreController('https', false),
        new CoreController('https', true, 'readonly'), new CoreController('https', true, 'admin', true)
    ] as $rejected) {
        if ($rejected->checkAction()['ok'] || ProxyCores::$refreshes !== 1) {
            throw new \RuntimeException('An unauthorized core check must not refresh the catalog.');
        }
    }
    Config::$noRoot = true;
    if ((new CoreController('https'))->statusAction()['ok']) {
        throw new \RuntimeException('Non-root WebGUI mode must not advertise core management.');
    }
    echo "Core controller HTTPS, permissions, and status fixtures passed.\n";
}
