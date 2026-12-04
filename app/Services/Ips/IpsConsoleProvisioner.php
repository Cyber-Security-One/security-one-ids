<?php

namespace App\Services\Ips;

use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;

/**
 * Puts the IPS console binary on macOS and Windows hosts, and keeps it current.
 *
 * The binaries are not in git — four platforms at ~8MB each, rebuilt on every
 * release, would grow every clone forever — so a host that updated by
 * `git reset --hard origin/main` has the code that expects the console and not
 * the console. This closes that gap on the sync cycle the host already runs.
 *
 * Integrity comes from git, not from the download. `release.json` pins the
 * SHA-256 of every asset, and it arrives through the same channel as the PHP
 * that runs as root on this host; a file whose hash does not match is
 * discarded, whatever served it. Someone able to replace a release asset gains
 * nothing, and someone able to change release.json could already change the
 * agent itself.
 */
final class IpsConsoleProvisioner
{
    /** After a failure, wait this long before downloading again. */
    private const RETRY_AFTER = 3600;

    /** @var \Closure(string): ?string url in, body out (null on failure) */
    private \Closure $fetch;

    public function __construct(
        private ?string $baseDir = null,
        private ?string $os = null,
        private ?string $machine = null,
        ?\Closure $fetch = null,
        private ?\Closure $shortcut = null,
    ) {
        $this->baseDir ??= base_path('desktop/ipsconsole');
        $this->os ??= PHP_OS_FAMILY;
        $this->machine ??= php_uname('m');
        $this->fetch = $fetch ?? function (string $url): ?string {
            $response = Http::timeout(180)->withOptions(['allow_redirects' => true])->get($url);

            return $response->successful() ? $response->body() : null;
        };
    }

    /**
     * @return array{status:string, path?:string, error?:string}
     */
    public function ensure(array $config = []): array
    {
        if (($config['addons']['ips_console_autoinstall'] ?? true) === false) {
            return ['status' => 'disabled_by_hub'];
        }

        $key = $this->platformKey();

        if ($key === null) {
            return ['status' => 'not_applicable'];
        }

        $release = $this->release();
        $asset = $release['assets'][$key] ?? null;

        if ($release === null || !is_array($asset) || empty($asset['name']) || empty($asset['sha256'])) {
            return ['status' => 'no_pinned_asset', 'error' => "release.json has no asset for {$key}"];
        }

        $path = $this->baseDir . DIRECTORY_SEPARATOR . 'dist' . DIRECTORY_SEPARATOR . basename((string) $asset['name']);
        $want = strtolower((string) $asset['sha256']);

        if (is_file($path) && hash_file('sha256', $path) === $want) {
            $this->ensureShortcut($path);

            return ['status' => 'current', 'path' => $path];
        }

        $marker = $this->baseDir . DIRECTORY_SEPARATOR . 'dist' . DIRECTORY_SEPARATOR . '.last_failure';

        if (is_file($marker) && time() - (int) @file_get_contents($marker) < self::RETRY_AFTER) {
            return ['status' => 'backing_off', 'path' => $path];
        }

        $url = sprintf(
            'https://github.com/%s/releases/download/%s/%s',
            $release['repo'],
            rawurlencode((string) $release['tag']),
            rawurlencode((string) $asset['name'])
        );

        @mkdir(dirname($path), 0755, true);
        $body = null;

        try {
            $body = ($this->fetch)($url);
        } catch (\Throwable $e) {
            Log::warning('[IPS console] download failed: ' . $e->getMessage());
        }

        if (!is_string($body) || $body === '') {
            @file_put_contents($marker, (string) time());

            return ['status' => 'download_failed', 'error' => $url];
        }

        if (hash('sha256', $body) !== $want) {
            @file_put_contents($marker, (string) time());
            Log::error('[IPS console] downloaded binary does not match the pinned hash; discarded', ['url' => $url]);

            return ['status' => 'hash_mismatch', 'error' => $url];
        }

        // Write beside, then rename: a half-written executable must never be
        // what the shortcut or the menu bar launches.
        $tmp = $path . '.download';

        if (@file_put_contents($tmp, $body) === false || !@chmod($tmp, 0755)) {
            @unlink($tmp);

            return ['status' => 'write_failed', 'error' => dirname($path)];
        }

        if (is_file($path)) {
            // Windows will not rename over a running executable; the old one
            // keeps serving until the next sign-in, and the next cycle retries.
            @unlink($path);
        }

        if (!@rename($tmp, $path)) {
            @unlink($tmp);

            return ['status' => 'in_use', 'path' => $path];
        }

        @unlink($marker);
        $this->ensureShortcut($path);
        Log::info('[IPS console] installed', ['path' => $path, 'tag' => $release['tag']]);

        return ['status' => 'installed', 'path' => $path];
    }

    /** windows-amd64, darwin-arm64, … or null where there is no console. */
    public function platformKey(): ?string
    {
        $os = match ($this->os) {
            'Windows' => 'windows',
            'Darwin' => 'darwin',
            default => null,
        };

        $arch = match (strtolower((string) $this->machine)) {
            'x86_64', 'amd64', 'x64' => 'amd64',
            'arm64', 'aarch64' => 'arm64',
            default => null,
        };

        return $os !== null && $arch !== null ? "{$os}-{$arch}" : null;
    }

    private function release(): ?array
    {
        $raw = @file_get_contents($this->baseDir . DIRECTORY_SEPARATOR . 'release.json');
        $decoded = is_string($raw) ? json_decode($raw, true) : null;

        if (!is_array($decoded) || empty($decoded['tag']) || empty($decoded['repo'])
            || !preg_match('#^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$#', (string) $decoded['repo'])) {
            return null;
        }

        return $decoded;
    }

    /**
     * Windows: start the tray at every user's sign-in. The installer does this
     * for new hosts; this does it for the ones installed before the console.
     */
    private function ensureShortcut(string $exe): void
    {
        if ($this->os !== 'Windows') {
            return;
        }

        if ($this->shortcut !== null) {
            ($this->shortcut)($exe);

            return;
        }

        $startup = (getenv('ProgramData') ?: 'C:\\ProgramData') . '\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp';
        $link = $startup . '\\Security One IPS.lnk';

        if (is_file($link)) {
            return;
        }

        $q = fn (string $s): string => "'" . str_replace("'", "''", $s) . "'";
        $agent = base_path();
        $script = '$s = New-Object -ComObject WScript.Shell; '
            . '$l = $s.CreateShortcut(' . $q($link) . '); '
            . '$l.TargetPath = ' . $q($exe) . '; '
            . '$l.Arguments = ' . $q('--agent "' . $agent . '"') . '; '
            . '$l.WorkingDirectory = ' . $q($agent) . '; $l.Save()';

        (new ProcessCommandRunner())->run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', $script], 30);
    }
}
