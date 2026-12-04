<?php

namespace App\Services\Ips;

/**
 * The IPS's record of what it has decided: blocks, allowlist, hit counters,
 * recent decisions, and the enforcer's memo.
 *
 * One JSON file rather than the EDR spool, because the consoles read it
 * without privileges — the macOS menu bar runs as the logged-in user and the
 * Windows tray in the user's session — and a SQLite file being written by root
 * is not something an unprivileged reader can open safely. It holds no
 * secrets, so it is written world-readable on purpose.
 *
 * Every change goes through mutate(), under an exclusive lock: the watchdog's
 * enforcement loop, an operator in the console and a Hub command can all land
 * in the same second.
 */
final class IpsStateStore
{
    public const RECENT_LIMIT = 200;

    private string $path;

    public function __construct(?string $path = null)
    {
        $this->path = $path ?? storage_path('app/ips/state.json');
    }

    public function path(): string
    {
        return $this->path;
    }

    public function read(): array
    {
        return self::shape($this->load());
    }

    /**
     * Load, change and save under one lock. The callback receives the state
     * by reference; whatever it returns is returned.
     */
    public function mutate(callable $change): mixed
    {
        $dir = dirname($this->path);

        if (!is_dir($dir)) {
            @mkdir($dir, 0755, true);
        }

        $lock = @fopen($this->path . '.lock', 'c');

        if ($lock === false) {
            throw new \RuntimeException('cannot open IPS state lock in ' . $dir);
        }

        try {
            flock($lock, LOCK_EX);
            $state = self::shape($this->load());
            $result = $change($state);
            $this->save(self::shape($state));

            return $result;
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    /** Append a decision to the recent list, newest first, bounded. */
    public static function remember(array &$state, array $entry): void
    {
        array_unshift($state['recent'], $entry + ['at' => time()]);

        if (count($state['recent']) > self::RECENT_LIMIT) {
            $state['recent'] = array_slice($state['recent'], 0, self::RECENT_LIMIT);
        }
    }

    private function load(): array
    {
        $raw = @file_get_contents($this->path);

        if ($raw === false || $raw === '') {
            return [];
        }

        $decoded = json_decode($raw, true);

        return is_array($decoded) ? $decoded : [];
    }

    private function save(array $state): void
    {
        $tmp = $this->path . '.' . getmypid() . '.tmp';
        $json = json_encode($state, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);

        if ($json === false || @file_put_contents($tmp, $json) === false) {
            @unlink($tmp);
            throw new \RuntimeException('cannot write IPS state to ' . dirname($this->path));
        }

        @chmod($tmp, 0644);

        if (!@rename($tmp, $this->path)) {
            @unlink($tmp);
            throw new \RuntimeException('cannot replace IPS state at ' . $this->path);
        }
    }

    private static function shape(array $state): array
    {
        return [
            'version' => 1,
            'blocks' => is_array($state['blocks'] ?? null) ? $state['blocks'] : [],
            'allow' => is_array($state['allow'] ?? null) ? $state['allow'] : [],
            'hits' => is_array($state['hits'] ?? null) ? $state['hits'] : [],
            'observed' => is_array($state['observed'] ?? null) ? $state['observed'] : [],
            'recent' => array_values(is_array($state['recent'] ?? null) ? $state['recent'] : []),
            'enforcer' => is_array($state['enforcer'] ?? null) ? $state['enforcer'] : [],
            'cycle' => is_array($state['cycle'] ?? null) ? $state['cycle'] : [],
        ];
    }
}
