<?php

declare(strict_types=1);

namespace OPNsense\BlankVpn\Api;

use DomainException;
use OPNsense\Base\ApiControllerBase;
use OPNsense\BlankVpn\BlankVpn;
use OPNsense\BlankVpn\Operations;
use OPNsense\BlankVpn\Policy;
use OPNsense\BlankVpn\PrivateBackup;
use OPNsense\BlankVpn\RoutingBackup;
use OPNsense\Core\Config;
use RuntimeException;

final class BackupController extends ApiControllerBase
{
    public function exportAction(): array
    {
        return $this->respond(static fn (): array => ['backup' => RoutingBackup::export(new BlankVpn())]);
    }

    public function previewAction(): array
    {
        return $this->respond(fn (string $user): array => RoutingBackup::preview(new BlankVpn(), $this->backupInput(), $user));
    }

    public function restoreAction(): array
    {
        return $this->respond(function (string $user): array {
            $backup = $this->backupInput();
            $token = $this->request->getPost('confirmation');
            if (!is_string($token) || !preg_match('/^[0-9a-f]{64}$/D', $token)) {
                throw new DomainException('Preview this settings file before confirming restore.');
            }
            return Operations::change(static fn (BlankVpn $model): array => RoutingBackup::restore($model, $backup, $user, $token));
        });
    }

    public function privateExportAction(): array
    {
        return $this->respond(function (string $user): array {
            $this->requireRoot($user);
            return ['backup' => PrivateBackup::export($this->privatePassword())];
        });
    }

    public function privatePreviewAction(): array
    {
        return $this->respond(function (string $user): array {
            $this->requireRoot($user);
            return ['preview' => PrivateBackup::preview($this->privateBackupInput(), $this->privatePassword())];
        });
    }

    public function privateRestoreAction(): array
    {
        return $this->respond(function (string $user): array {
            $this->requireRoot($user);
            if (Policy::anyEnabled(Policy::settings(new BlankVpn()))) {
                throw new DomainException('Turn off Local and Tailscale Blank VPN routing before restoring private data.');
            }
            return PrivateBackup::restore($this->privateBackupInput(), $this->privatePassword());
        });
    }

    private function requireRoot(string $user): void
    {
        if ($user !== 'root') {
            throw new DomainException('Sign in to the OPNsense WebGUI as root to manage encrypted private backups.');
        }
    }

    private function privatePassword(): string
    {
        $password = $this->request->getPost('password');
        if (!is_string($password) || strlen($password) < 16 || strlen($password) > 256) {
            throw new DomainException('Enter a backup password of 16 to 256 characters.');
        }
        return $password;
    }

    private function privateBackupInput(): string
    {
        $backup = $this->request->getPost('backup');
        if (!is_string($backup) || $backup === '' || strlen($backup) > PrivateBackup::MAX_BYTES) {
            throw new DomainException('Choose a private data backup of up to 32 MiB.');
        }
        return $backup;
    }

    private function backupInput(): string
    {
        $backup = $this->request->getPost('backup');
        if (!is_string($backup) || $backup === '' || strlen($backup) > RoutingBackup::MAX_BYTES) {
            throw new DomainException('Choose a Blank VPN & Proxy settings backup of up to 64 MiB.');
        }
        return $backup;
    }

    private function respond(callable $operation): array
    {
        $this->response->setHeader('Cache-Control', 'no-store');
        try {
            $user = $this->getUserName();
            if (!$this->request->isPost() || $this->request->getScheme() !== 'https' || $this->isExternalClient() ||
                !is_string($user) || $user === '' || isset(Config::getInstance()->object()->system->webgui->noroot) ||
                is_file('/var/run/www_non_root')) {
                throw new DomainException('Open the standard OPNsense WebGUI over HTTPS to manage backups.');
            }
            $this->throwReadOnly();
            return ['ok' => true] + Operations::exclusive(static fn (): array => $operation($user));
        } catch (DomainException | \InvalidArgumentException | \OPNsense\Base\UserException $error) {
            return ['ok' => false, 'error' => $error->getMessage()];
        } catch (RuntimeException $error) {
            if ($error::class === RuntimeException::class) {
                return ['ok' => false, 'error' => $error->getMessage()];
            }
            return ['ok' => false, 'error' => 'Blank VPN & Proxy could not verify the settings backup.'];
        } catch (\Throwable $error) {
            syslog(LOG_ERR, 'Blank VPN backup operation failed: ' . $error::class . ' at ' .
                basename($error->getFile()) . ':' . $error->getLine());
            return ['ok' => false, 'error' => 'The backup operation could not be completed. Check the router log.'];
        }
    }
}
