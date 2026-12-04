<?php

namespace App\Console\Commands;

use App\Services\Ips\IpsController;
use App\Services\LogCursor;
use App\Services\Network\SuricataCorrelator;
use App\Services\Response\EdrActionLedger;
use Illuminate\Console\Command;

/**
 * The IPS control layer from the command line — and the only door the
 * consoles use.
 *
 *   ids:ips status [--json]           what is blocked, why, and whether it holds
 *   ids:ips enforce                   one cycle; the watchdog runs this every 15s
 *   ids:ips block <ip> [--ttl] [--reason]
 *   ids:ips unblock <ip>
 *   ids:ips allow <ip|cidr> [--reason]
 *   ids:ips disallow <ip|cidr>
 *   ids:ips flush [--source=ips|hub|edr|manual]
 *
 * Everything except status changes the firewall, so it needs root on macOS
 * and an elevated prompt on Windows. The consoles get there through the OS's
 * own elevation prompt, per action, rather than by running privileged.
 */
class IpsCommand extends Command
{
    protected $signature = 'ids:ips
        {action=status : status|enforce|block|unblock|allow|disallow|flush}
        {target? : IP address, or CIDR for allow/disallow}
        {--ttl=3600 : Block duration in seconds (block)}
        {--reason= : Why (block, allow)}
        {--source= : Limit flush to one source}
        {--eve= : eve.json path (enforce); defaults to the Suricata engine\'s}
        {--no-live : Do not read the firewall back (status)}
        {--json : Machine-readable output}';

    protected $description = 'Control the host IPS (pf on macOS, Windows Firewall on Windows)';

    public function handle(): int
    {
        $action = (string) $this->argument('action');
        $target = (string) ($this->argument('target') ?? '');

        if (in_array($action, ['block', 'unblock', 'allow', 'disallow'], true) && $target === '') {
            return $this->finish(['success' => false, 'error' => "{$action} needs an address"]);
        }

        $ledger = null;

        // Only actions that change something write the audit trail. Opening
        // the ledger creates its SQLite file, and `status` is what the
        // unprivileged consoles call every ten seconds.
        if ($action !== 'status') {
            try {
                $candidate = new EdrActionLedger();
                $ledger = $candidate->isAvailable() ? $candidate : null;
            } catch (\Throwable) {
                // No ledger: the IPS still works, it just cannot write the
                // audit trail.
            }
        }

        $controller = IpsController::forHost(
            $ledger,
            fn (array $alerts): array => app(SuricataCorrelator::class)->attribute($alerts)
        );

        try {
            $result = match ($action) {
                'status' => $controller->status($this->hubConfig(), !$this->option('no-live')),
                'enforce' => $this->enforce($controller),
                'block' => $controller->block($target, (int) $this->option('ttl'), (string) ($this->option('reason') ?? ''), IpsController::SOURCE_MANUAL),
                'unblock' => $controller->unblock($target),
                'allow' => $controller->allow($target, (string) ($this->option('reason') ?? '')),
                'disallow' => $controller->disallow($target),
                'flush' => $controller->flush($this->option('source') ? (string) $this->option('source') : null),
                default => ['success' => false, 'error' => "unknown action: {$action}"],
            };
        } catch (\Throwable $e) {
            $result = ['success' => false, 'error' => $e->getMessage()];
        }

        if ($action === 'status' && !$this->option('json')) {
            $this->render($result);

            return 0;
        }

        return $this->finish($result);
    }

    private function enforce(IpsController $controller): array
    {
        $eve = (string) ($this->option('eve') ?: $this->evePath());
        $cursorPath = storage_path('app/ips/eve.cursor.json');
        $cursor = new LogCursor($cursorPath, 4 * 1024 * 1024);

        // First run starts at the tail. Replaying an existing eve.json would
        // enforce against yesterday's traffic, all at once.
        if (!is_file($cursorPath) && is_file($eve)) {
            clearstatcache(true, $eve);
            @mkdir(dirname($cursorPath), 0755, true);
            $cursor->commit([
                'inode' => (int) @fileinode($eve),
                'position' => (int) @filesize($eve),
                'fingerprint' => null,
            ]);
        }

        $read = is_file($eve) ? $cursor->read($eve) : ['lines' => [], 'cursor' => null];
        $events = [];

        foreach ($read['lines'] as $line) {
            // Cheap prefilter: most of eve.json is flow, dns and stats.
            if (!str_contains($line, '"event_type":"alert"') && !str_contains($line, '"event_type":"drop"')) {
                continue;
            }

            $event = json_decode($line, true);

            if (is_array($event)) {
                $events[] = $event;
            }
        }

        $summary = $controller->enforce($this->hubConfig(), $events);
        $cursor->commit($read['cursor']);

        return ['success' => true, 'eve' => $eve, 'eve_present' => is_file($eve)] + $summary;
    }

    /**
     * Where Suricata writes eve.json — the same candidates SuricataEngine
     * checks, resolved here because constructing SuricataEngine on Windows
     * runs `setx /M CYGWIN` whenever the variable is absent from the current
     * environment. The IPS loop's environment never picks up a setx, so that
     * would rewrite the machine registry every fifteen seconds.
     */
    private function evePath(): string
    {
        $dirs = PHP_OS_FAMILY === 'Windows'
            ? ['C:\\Suricata\\log', 'C:\\Program Files\\Suricata\\log']
            : ['/var/log/suricata', '/opt/homebrew/var/log/suricata', '/usr/local/var/log/suricata'];

        foreach ($dirs as $dir) {
            if (is_dir($dir)) {
                return $dir . DIRECTORY_SEPARATOR . 'eve.json';
            }
        }

        return $dirs[0] . DIRECTORY_SEPARATOR . 'eve.json';
    }

    private function finish(array $result): int
    {
        if ($this->option('json')) {
            $this->line((string) json_encode($result, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
        } elseif (array_key_exists('success', $result) && !$result['success']) {
            $this->error('ips: ' . ($result['error'] ?? 'failed'));
        } else {
            $this->line('ips: ' . json_encode($result, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
        }

        return ($result['success'] ?? true) ? 0 : 1;
    }

    private function render(array $s): void
    {
        $this->newLine();
        $this->line("  <options=bold>IPS</>  {$s['state']} · {$s['enforcer']} · stage {$s['policy']['stage']}"
            . ($s['policy']['enabled'] ? '' : ' · <fg=gray>Hub IPS off</>'));

        $fw = $s['firewall'];
        $this->line('  Firewall  ' . match (true) {
            !$s['supported'] => '<fg=gray>not used on this platform</>',
            $fw['active'] === true => '<fg=green>active</>',
            $fw['active'] === false => '<fg=red>inactive</>',
            default => '<fg=gray>unknown (run as root to read it)</>',
        } . ' · enforced ' . ($fw['enforced_live'] ?? $fw['enforced_last_apply'] ?? '-'));

        if ($fw['last_error']) {
            $this->line("  <fg=yellow>→ {$fw['last_error']}</>");
        }

        $this->line('  Blocks    ' . $s['counts']['blocks'] . ' ' . json_encode($s['counts']['by_source'])
            . ' · allowlist ' . $s['counts']['allowlist'] . ' · watching ' . $s['counts']['watching']);

        foreach (array_slice($s['blocks'], 0, 15) as $b) {
            $proc = $b['process']['processes'][0]['path'] ?? null;
            $this->line(sprintf(
                '    %s %-39s %-7s %s%s',
                $b['enforced'] ? '<fg=red>■</>' : '<fg=gray>□</>',
                $b['ip'],
                $b['source'] ?? '?',
                mb_strimwidth((string) ($b['reason'] ?? ''), 0, 60, '…'),
                $proc ? "  <fg=cyan>← {$proc}</>" : ''
            ));
        }

        if ($s['action']) {
            $this->newLine();
            $this->line("  <fg=yellow>→</> {$s['action']}");
        }

        $this->newLine();
    }

    private function hubConfig(): array
    {
        $raw = @file_get_contents(storage_path('app/waf_config.json'));
        $decoded = is_string($raw) ? json_decode($raw, true) : null;

        return is_array($decoded) ? $decoded : [];
    }
}
