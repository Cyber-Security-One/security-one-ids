<?php

namespace Tests\Unit;

use App\Services\Ips\CommandRunner;
use App\Services\Ips\Enforcers\PfEnforcer;
use App\Services\Ips\Enforcers\WindowsFirewallEnforcer;
use PHPUnit\Framework\TestCase;

/**
 * pfctl is simulated by a small model of pf that holds an anchor ruleset, a
 * table and an enabled flag, and answers the commands the way pfctl does. The
 * assertions are on that model's end state — whether a packet to the address
 * would be dropped — not on which commands were sent.
 */
class IpsEnforcerTest extends TestCase
{
    private function pf(bool $enabled = false, bool $hook = true): object
    {
        return new class($enabled, $hook) implements CommandRunner {
            public array $rules = [];
            public array $table = [];
            public array $legacy = ['203.0.113.1'];
            public array $tokens = [];
            public array $calls = [];

            public function __construct(public bool $enabled, public bool $hook)
            {
            }

            public function drops(string $ip): bool
            {
                return $this->enabled && $this->hook
                    && str_contains(implode("\n", $this->rules), 'block drop in quick from <security_one_ips>')
                    && in_array($ip, $this->table, true);
            }

            public function run(array $argv, int $timeoutSeconds = 15, ?string $stdin = null): array
            {
                $this->calls[] = implode(' ', $argv);
                $a = array_slice($argv, 1);
                $ok = fn (string $out = '', string $err = '') => ['exit' => 0, 'out' => $out, 'err' => $err];

                if ($a === ['-s', 'info']) {
                    return $ok('Status: ' . ($this->enabled ? 'Enabled' : 'Disabled') . " for 0 days\n");
                }

                if ($a === ['-s', 'rules']) {
                    return $ok($this->hook ? "scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" all\n" : '');
                }

                if ($a === ['-E']) {
                    $this->enabled = true;
                    $this->tokens[] = '1234';

                    return $ok('', "pf enabled\nToken : 1234\n");
                }

                if ($a[0] === '-X') {
                    $this->tokens = array_values(array_diff($this->tokens, [$a[1]]));
                    $this->enabled = $this->tokens !== [];

                    return $ok('', "pf disabled\n");
                }

                if ($a[0] === '-a' && $a[1] === 'security-one-ids') {
                    $this->legacy = [];

                    return $ok();
                }

                if ($a[0] === '-a' && $a[1] === PfEnforcer::ANCHOR) {
                    $rest = array_slice($a, 2);

                    if ($rest === ['-s', 'rules']) {
                        return $ok(implode("\n", array_filter($this->rules, fn ($r) => str_starts_with($r, 'block'))));
                    }

                    if ($rest === ['-f', '-']) {
                        $this->rules = array_filter(explode("\n", (string) $stdin));
                        $this->table = []; // a ruleset load redefines the table

                        return $ok();
                    }

                    if ($rest[0] === '-t') {
                        $op = $rest[3];

                        if ($op === 'flush') {
                            $this->table = [];
                        } elseif ($op === 'replace') {
                            $this->table = array_values(array_filter(explode("\n", (string) $stdin)));
                        } elseif ($op === 'show') {
                            return $ok(implode("\n", array_map(fn ($ip) => "   {$ip}", $this->table)) . "\n");
                        }

                        return $ok();
                    }
                }

                return ['exit' => 1, 'out' => '', 'err' => 'unexpected: ' . implode(' ', $argv)];
            }
        };
    }

    public function test_pf_blocked_address_is_actually_dropped(): void
    {
        $pf = $this->pf();
        $r = (new PfEnforcer($pf, true))->apply(['203.0.113.9'], []);

        $this->assertTrue($r['ok'], (string) $r['error']);
        $this->assertTrue($pf->drops('203.0.113.9'));
        $this->assertFalse($pf->drops('203.0.113.10'));
        $this->assertSame('1234', $r['memo']['pf_token']);
    }

    public function test_pf_rules_are_loaded_before_the_table_is_filled(): void
    {
        // Loading an anchor ruleset redefines its table; filling first and
        // loading second would leave an empty table and report success.
        $pf = $this->pf(enabled: true);
        (new PfEnforcer($pf, true))->apply(['203.0.113.9'], []);

        $this->assertSame(['203.0.113.9'], $pf->table);
    }

    public function test_pf_reference_released_when_nothing_left_to_block(): void
    {
        $pf = $this->pf();
        $enforcer = new PfEnforcer($pf, true);
        $memo = $enforcer->apply(['203.0.113.9'], [])['memo'];
        $r = $enforcer->apply([], $memo);

        $this->assertTrue($r['ok']);
        $this->assertFalse($pf->enabled, 'pf left as the IPS found it');
        $this->assertArrayNotHasKey('pf_token', $r['memo']);
    }

    public function test_pf_never_enabled_by_ips_just_to_hold_an_empty_set(): void
    {
        $pf = $this->pf();
        (new PfEnforcer($pf, true))->apply([], []);

        $this->assertFalse($pf->enabled);
    }

    public function test_pf_missing_com_apple_hook_is_an_error_not_a_success(): void
    {
        $pf = $this->pf(hook: false);
        $r = (new PfEnforcer($pf, true))->apply(['203.0.113.9'], []);

        $this->assertFalse($r['ok']);
        $this->assertStringStartsWith('com_apple_anchor_missing', $r['error']);
    }

    public function test_pf_legacy_table_is_emptied_once(): void
    {
        $pf = $this->pf();
        $memo = (new PfEnforcer($pf, true))->apply([], [])['memo'];

        $this->assertSame([], $pf->legacy);
        $calls = count($pf->calls);
        (new PfEnforcer($pf, true))->apply([], $memo);
        $this->assertNotContains('/sbin/pfctl -a security-one-ids -t ids_block -T kill', array_slice($pf->calls, $calls));
    }

    public function test_pf_inspect_reads_the_table_back(): void
    {
        $pf = $this->pf();
        $e = new PfEnforcer($pf, true);
        $e->apply(['203.0.113.9', '2001:db8::9'], []);

        $this->assertSame(['active' => true, 'enforced' => 2], array_intersect_key($e->inspect(), ['active' => 1, 'enforced' => 1]));
    }

    /* ------------------------------------------------------------------ */

    public function test_windows_script_never_embeds_an_unvalidated_string(): void
    {
        $script = WindowsFirewallEnforcer::script([
            '203.0.113.9',
            "1.2.3.4'); Remove-Item -Recurse C:\\ #",
            '$(Stop-Computer)',
            '2001:DB8::9',
        ]);

        $this->assertStringContainsString("'203.0.113.9'", $script);
        $this->assertStringContainsString("'2001:db8::9'", $script, 'normalized');
        $this->assertStringNotContainsString('Remove-Item -Recurse', $script);
        $this->assertStringNotContainsString('Stop-Computer', $script);
    }

    public function test_windows_empty_set_creates_no_rules(): void
    {
        // An empty RemoteAddress is "Any": a block rule with it cuts the host off.
        $script = WindowsFirewallEnforcer::script([]);

        $this->assertStringNotContainsString('$chunks += ', $script);
        $this->assertStringContainsString('Remove-NetFirewallRule', $script, 'stale rules are still removed');
    }

    public function test_windows_addresses_are_chunked(): void
    {
        $ips = [];

        for ($i = 0; $i < WindowsFirewallEnforcer::CHUNK + 5; $i++) {
            $ips[] = '203.0.' . intdiv($i, 250) . '.' . ($i % 250 + 1);
        }

        $this->assertSame(2, substr_count(WindowsFirewallEnforcer::script($ips), '$chunks += ,@('));
    }

    public function test_windows_any_rule_is_torn_down(): void
    {
        $runner = new class implements CommandRunner {
            public array $scripts = [];

            public function run(array $argv, int $timeoutSeconds = 15, ?string $stdin = null): array
            {
                $file = end($argv);
                $this->scripts[] = is_file($file) ? file_get_contents($file) : '';

                return ['exit' => 0, 'out' => '{"rules":2,"addresses":0,"any_rules":2,"profiles_enabled":3}', 'err' => ''];
            }
        };

        $dir = sys_get_temp_dir() . '/ips-win-' . bin2hex(random_bytes(3));
        mkdir($dir);
        $r = (new WindowsFirewallEnforcer($runner, true, $dir))->apply(['203.0.113.9'], []);

        $this->assertFalse($r['ok']);
        $this->assertSame('any_address_rule_removed', $r['error']);
        $this->assertStringContainsString("Get-NetFirewallRule -Group 'SecurityOne IPS'", end($runner->scripts));
        $this->assertStringStartsWith("\xEF\xBB\xBF", $runner->scripts[0], 'BOM, or PowerShell 5.1 reads ANSI');
        $this->assertSame([], glob($dir . '/*'), 'scratch scripts removed');
        rmdir($dir);
    }

    public function test_windows_disabled_firewall_is_reported(): void
    {
        $runner = new class implements CommandRunner {
            public function run(array $argv, int $timeoutSeconds = 15, ?string $stdin = null): array
            {
                return ['exit' => 0, 'out' => "noise\n{\"rules\":2,\"addresses\":1,\"any_rules\":0,\"profiles_enabled\":0}", 'err' => ''];
            }
        };

        $dir = sys_get_temp_dir() . '/ips-win-' . bin2hex(random_bytes(3));
        mkdir($dir);
        $r = (new WindowsFirewallEnforcer($runner, true, $dir))->apply(['203.0.113.9'], []);
        rmdir($dir);

        $this->assertFalse($r['ok']);
        $this->assertStringStartsWith('firewall_profiles_disabled', $r['error']);
    }
}
