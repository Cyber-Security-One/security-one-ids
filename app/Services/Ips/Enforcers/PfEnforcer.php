<?php

namespace App\Services\Ips\Enforcers;

use App\Services\Ips\CommandRunner;

/**
 * macOS: drops traffic through pf, in an anchor the stock ruleset evaluates.
 *
 * The previous enforcer added addresses to a table in an anchor called
 * `security-one-ids` — and nothing ever loaded a rule that referenced that
 * table, and nothing hooked that anchor into /etc/pf.conf. pf evaluates only
 * anchors the main ruleset names, so the table was a list with no effect. Even
 * on the rare cycle when an address reached it, no packet was dropped.
 *
 * The stock macOS /etc/pf.conf has carried `anchor "com.apple/*"` since 10.7,
 * and the `*` makes pf evaluate every sub-anchor under com.apple, including
 * ones loaded at runtime. Loading our rules at `com.apple/250.SecurityOneIPS`
 * therefore puts them in the evaluated path without editing a system file the
 * OS rewrites on upgrade. Whether that hook is present is checked on every
 * apply and reported rather than assumed.
 *
 * pf itself is enabled with `pfctl -E`, which is reference-counted: it returns
 * a token, and `pfctl -X <token>` releases our reference without disabling pf
 * for anything else that enabled it. The token is only taken while there is
 * something to block, and released when the set empties, so a host with no
 * blocks is left exactly as the IPS found it.
 */
final class PfEnforcer implements IpsEnforcer
{
    public const ANCHOR = 'com.apple/250.SecurityOneIPS';
    public const TABLE = 'security_one_ips';

    /** The table the previous enforcer filled, emptied once on upgrade. */
    private const LEGACY_ANCHOR = 'security-one-ids';
    private const LEGACY_TABLE = 'ids_block';

    private const PFCTL = '/sbin/pfctl';

    public function __construct(private CommandRunner $runner, private ?bool $supported = null)
    {
    }

    public function name(): string
    {
        return 'pf';
    }

    public function isSupported(): bool
    {
        return $this->supported ?? (PHP_OS_FAMILY === 'Darwin' && is_executable(self::PFCTL));
    }

    public function unsupportedReason(): ?string
    {
        return $this->isSupported() ? null : '找不到 /sbin/pfctl（只支援 macOS）';
    }

    public static function rules(): string
    {
        $t = self::TABLE;

        return "table <{$t}> persist\n"
            . "block drop in quick from <{$t}> to any\n"
            . "block drop out quick from any to <{$t}>\n";
    }

    public function apply(array $addresses, array $memo): array
    {
        if (!$this->isSupported()) {
            return $this->result(false, 0, 'unsupported', $memo);
        }

        $detail = [];

        if (empty($memo['legacy_cleared'])) {
            $this->pfctl(['-a', self::LEGACY_ANCHOR, '-t', self::LEGACY_TABLE, '-T', 'kill']);
            $memo['legacy_cleared'] = time();
        }

        // Rules first: loading an anchor ruleset redefines its tables, so the
        // table is filled after, never before.
        $rules = $this->pfctl(['-a', self::ANCHOR, '-s', 'rules']);

        if (!str_contains($rules['out'], self::TABLE)) {
            $load = $this->pfctl(['-a', self::ANCHOR, '-f', '-'], self::rules());

            if ($load['exit'] !== 0) {
                return $this->result(false, 0, 'anchor_load_failed: ' . $this->firstLine($load), $memo);
            }

            $detail['anchor_loaded'] = true;
        }

        $table = $addresses === []
            ? $this->pfctl(['-a', self::ANCHOR, '-t', self::TABLE, '-T', 'flush'])
            : $this->pfctl(['-a', self::ANCHOR, '-t', self::TABLE, '-T', 'replace', '-f', '-'], implode("\n", $addresses) . "\n");

        if ($table['exit'] !== 0) {
            return $this->result(false, 0, 'table_replace_failed: ' . $this->firstLine($table), $memo, $detail);
        }

        $enabled = $this->pfEnabled();

        if ($addresses !== [] && !$enabled) {
            $enable = $this->pfctl(['-E']);

            if (preg_match('/Token\s*:\s*(\d+)/', $enable['out'] . $enable['err'], $m)) {
                $memo['pf_token'] = $m[1];
            }

            $enabled = $this->pfEnabled();

            if (!$enabled) {
                return $this->result(false, 0, 'pf_enable_failed: ' . $this->firstLine($enable), $memo, $detail);
            }

            $detail['pf_enabled_by_ips'] = true;
        } elseif ($addresses === [] && !empty($memo['pf_token'])) {
            $this->pfctl(['-X', (string) $memo['pf_token']]);
            unset($memo['pf_token']);
            $detail['pf_reference_released'] = true;
        }

        if ($addresses !== [] && !$this->hookPresent()) {
            // The table is full and pf is on, and none of it is evaluated.
            // Saying so is the whole point of checking.
            return $this->result(false, 0, 'com_apple_anchor_missing: /etc/pf.conf 沒有 anchor "com.apple/*"，封鎖不會生效', $memo, $detail);
        }

        $live = $this->tableSize();

        return $this->result(
            $live === count($addresses),
            $live ?? 0,
            $live === count($addresses) ? null : 'table_size_mismatch: want ' . count($addresses) . ', kernel holds ' . ($live ?? 'unknown'),
            $memo,
            $detail
        );
    }

    public function inspect(): array
    {
        if (!$this->isSupported()) {
            return ['active' => null, 'enforced' => null, 'detail' => []];
        }

        $info = $this->pfctl(['-s', 'info']);

        if ($info['exit'] !== 0) {
            // Unprivileged: pfctl refuses to open /dev/pf.
            return ['active' => null, 'enforced' => null, 'detail' => ['error' => $this->firstLine($info)]];
        }

        $enabled = str_contains($info['out'], 'Status: Enabled');
        $size = $this->tableSize();
        $hook = $this->hookPresent();

        return [
            'active' => $enabled && $hook,
            'enforced' => $size,
            'detail' => ['pf_enabled' => $enabled, 'com_apple_hook' => $hook, 'anchor' => self::ANCHOR],
        ];
    }

    public function verifyInterval(): int
    {
        return 60;
    }

    private function pfEnabled(): bool
    {
        return str_contains($this->pfctl(['-s', 'info'])['out'], 'Status: Enabled');
    }

    private function hookPresent(): bool
    {
        return str_contains($this->pfctl(['-s', 'rules'])['out'], 'com.apple/*');
    }

    private function tableSize(): ?int
    {
        $show = $this->pfctl(['-a', self::ANCHOR, '-t', self::TABLE, '-T', 'show']);

        if ($show['exit'] !== 0) {
            return null;
        }

        return count(array_filter(array_map('trim', explode("\n", $show['out'])), fn ($l) => $l !== ''));
    }

    private function pfctl(array $args, ?string $stdin = null): array
    {
        return $this->runner->run(array_merge([self::PFCTL], $args), 10, $stdin);
    }

    private function firstLine(array $r): string
    {
        $text = trim($r['err'] !== '' ? $r['err'] : $r['out']);

        return strtok($text, "\n") ?: ('exit ' . $r['exit']);
    }

    private function result(bool $ok, int $enforced, ?string $error, array $memo, array $detail = []): array
    {
        return ['ok' => $ok, 'enforced' => $enforced, 'error' => $error, 'memo' => $memo, 'detail' => $detail];
    }
}
