<?php

namespace Tests\Unit;

use App\Services\Ips\Enforcers\IpsEnforcer;
use App\Services\Ips\IpsController;
use App\Services\Ips\IpsSafetyGuard;
use App\Services\Ips\IpsStateStore;
use App\Services\Response\EdrActionLedger;
use Tests\TestCase;

/**
 * The firewall is a fake that records what it was told to hold. Assertions are
 * on that — the set the kernel would end up with — rather than on the state
 * file, because the state file being right while the firewall is wrong is the
 * failure this codebase has already shipped twice.
 */
class IpsControllerTest extends TestCase
{
    private const HOST = '192.168.1.114';

    private string $dir;
    private int $now = 1_800_000_000;
    private array $hub = [];
    private object $fw;

    protected function setUp(): void
    {
        parent::setUp();
        $this->dir = sys_get_temp_dir() . '/ips-test-' . bin2hex(random_bytes(4));
        mkdir($this->dir);

        $this->fw = new class implements IpsEnforcer {
            public array $held = [];
            public int $applies = 0;
            public ?string $fail = null;

            public function name(): string { return 'fake'; }
            public function isSupported(): bool { return true; }
            public function unsupportedReason(): ?string { return null; }
            public function verifyInterval(): int { return 60; }

            public function apply(array $addresses, array $memo): array
            {
                $this->applies++;

                if ($this->fail !== null) {
                    return ['ok' => false, 'enforced' => 0, 'error' => $this->fail, 'memo' => $memo, 'detail' => []];
                }

                $this->held = $addresses;

                return ['ok' => true, 'enforced' => count($addresses), 'error' => null, 'memo' => $memo, 'detail' => []];
            }

            public function inspect(): array
            {
                return ['active' => true, 'enforced' => count($this->held), 'detail' => []];
            }
        };
    }

    protected function tearDown(): void
    {
        foreach (glob($this->dir . '/*') ?: [] as $f) {
            @unlink($f);
        }
        @rmdir($this->dir);
        parent::tearDown();
    }

    private function controller(?EdrActionLedger $ledger = null, ?\Closure $attributor = null): IpsController
    {
        return new IpsController(
            new IpsStateStore($this->dir . '/state.json'),
            $this->fw,
            $ledger,
            fn (array $allow) => new IpsSafetyGuard([self::HOST], ['198.51.100.10'], $allow),
            fn () => $this->now,
            $attributor,
            fn () => $this->hub,
        );
    }

    private function config(string $stage = 'enforce', bool $enabled = true, array $extra = []): array
    {
        return ['ips_enabled' => $enabled, 'addons' => ['suricata_mode' => 'ips', 'ips_stage' => $stage] + $extra];
    }

    private function alert(string $src, int $severity = 1, string $dst = self::HOST): array
    {
        return [
            'timestamp' => date('c', $this->now),
            'event_type' => 'alert',
            'src_ip' => $src, 'src_port' => 51515, 'dest_ip' => $dst, 'dest_port' => 22, 'proto' => 'TCP',
            'alert' => ['action' => 'allowed', 'signature_id' => 2001219, 'signature' => 'ET SCAN Potential SSH Scan',
                'category' => 'Attempted Information Leak', 'severity' => $severity],
        ];
    }

    public function test_observe_mode_records_would_block_and_touches_nothing(): void
    {
        $c = $this->controller();
        $summary = $c->enforce($this->config('observe'), [$this->alert('203.0.113.9')]);

        $this->assertSame(1, $summary['would_block']);
        $this->assertSame(0, $summary['blocked']);
        $this->assertSame([], $this->fw->held);

        $status = $c->status($this->config('observe'));
        $this->assertSame('observing', $status['state']);
        $this->assertSame('would_block', $status['recent'][0]['action']);
        $this->assertSame('203.0.113.9', $status['recent'][0]['ip']);
    }

    public function test_observe_reports_a_noisy_peer_once_per_window(): void
    {
        $c = $this->controller();
        $flood = array_fill(0, 50, $this->alert('203.0.113.9'));
        $c->enforce($this->config('observe'), $flood);
        $c->enforce($this->config('observe'), [$this->alert('203.0.113.10')]);

        $recent = $c->status($this->config('observe'))['recent'];
        $this->assertCount(2, $recent, 'fifty hits from one peer are one decision');

        $this->now += 601;
        $c->enforce($this->config('observe'), [$this->alert('203.0.113.9')]);
        $this->assertCount(3, $c->status($this->config('observe'))['recent'], 'and reported again next window');
    }

    public function test_observe_is_the_default_when_the_hub_says_nothing(): void
    {
        $c = $this->controller();
        $c->enforce(['ips_enabled' => true, 'addons' => ['suricata_mode' => 'ips']], [$this->alert('203.0.113.9')]);

        $this->assertSame([], $this->fw->held);
    }

    public function test_hub_list_is_observed_too_until_enforce(): void
    {
        $c = $this->controller();
        $hub = ['blocked_ips' => [['ip' => '203.0.113.77', 'reason' => 'Blocked by Hub']]];

        $c->enforce($this->config('observe') + $hub, []);
        $this->assertSame([], $this->fw->held);
        $this->assertFalse($c->status($this->config('observe'))['blocks'][0]['enforced']);

        $c->enforce($this->config('enforce') + $hub, []);
        $this->assertSame(['203.0.113.77'], $this->fw->held);
    }

    public function test_manual_block_is_enforced_in_observe(): void
    {
        $c = $this->controller();
        $r = $c->block('203.0.113.66', 600, 'operator saw it');

        $this->assertTrue($r['success'], json_encode($r));
        $this->assertSame(['203.0.113.66'], $this->fw->held);
    }

    public function test_edr_block_in_enforce_reaches_the_firewall(): void
    {
        $this->hub = $this->config();
        $r = $this->controller()->block('203.0.113.66', 600, 'hub command', IpsController::SOURCE_EDR, 'act-1');

        $this->assertTrue($r['success']);
        $this->assertSame(['203.0.113.66'], $this->fw->held);
    }

    public function test_edr_block_in_observe_is_reported_as_not_done(): void
    {
        $this->hub = $this->config('observe');
        $r = $this->controller()->block('203.0.113.66', 600, 'hub command', IpsController::SOURCE_EDR, 'act-1');

        $this->assertFalse($r['success'], 'the responder must not mark an observed action applied');
        $this->assertSame('ips_stage_observe', $r['error']);
        $this->assertSame([], $this->fw->held);
    }

    public function test_enforce_blocks_severity_one_on_first_hit(): void
    {
        $c = $this->controller();
        $summary = $c->enforce($this->config(), [$this->alert('203.0.113.9')]);

        $this->assertSame(1, $summary['blocked']);
        $this->assertSame(['203.0.113.9'], $this->fw->held);
    }

    public function test_severity_two_needs_the_threshold_across_cycles(): void
    {
        $c = $this->controller();
        $cfg = $this->config('enforce', true, ['ips_sev2_threshold' => 3]);

        $c->enforce($cfg, [$this->alert('203.0.113.9', 2), $this->alert('203.0.113.9', 2)]);
        $this->assertSame([], $this->fw->held);

        $this->now += 30;
        $c->enforce($cfg, [$this->alert('203.0.113.9', 2)]);
        $this->assertSame(['203.0.113.9'], $this->fw->held);
    }

    public function test_hits_outside_the_window_do_not_count(): void
    {
        $c = $this->controller();
        $cfg = $this->config('enforce', true, ['ips_sev2_threshold' => 2, 'ips_window_seconds' => 60]);

        $c->enforce($cfg, [$this->alert('203.0.113.9', 2)]);
        $this->now += 120;
        $c->enforce($cfg, [$this->alert('203.0.113.9', 2)]);

        $this->assertSame([], $this->fw->held);
    }

    public function test_blocks_expire_and_leave_the_firewall(): void
    {
        $c = $this->controller();
        $cfg = $this->config('enforce', true, ['ips_block_ttl' => 300]);
        $c->enforce($cfg, [$this->alert('203.0.113.9')]);
        $this->assertSame(['203.0.113.9'], $this->fw->held);

        $this->now += 301;
        $summary = $c->enforce($cfg, []);

        $this->assertSame(1, $summary['expired']);
        $this->assertSame([], $this->fw->held);
    }

    public function test_switching_back_to_observe_lifts_automatic_blocks_but_keeps_manual(): void
    {
        $c = $this->controller();
        $c->enforce($this->config(), [$this->alert('203.0.113.9')]);
        $this->hub = $this->config();
        $c->block('203.0.113.66', 600, 'manual');
        $this->assertSame(['203.0.113.66', '203.0.113.9'], $this->fw->held);

        $this->now += 61;
        $c->enforce($this->config('observe'), []);

        $this->assertSame(['203.0.113.66'], $this->fw->held);
    }

    public function test_allowlisting_lifts_an_existing_block(): void
    {
        $c = $this->controller();
        $c->enforce($this->config(), [$this->alert('203.0.113.9')]);
        $this->hub = $this->config();
        $r = $c->allow('203.0.113.0/24', 'partner network');

        $this->assertSame(['203.0.113.9'], $r['lifted']);
        $this->assertSame([], $this->fw->held);

        $this->now += 10;
        $c->enforce($this->config(), [$this->alert('203.0.113.9')]);
        $this->assertSame([], $this->fw->held, 'and it is not re-blocked');
    }

    public function test_guard_refuses_manual_block_of_this_host_and_the_hub(): void
    {
        $c = $this->controller();

        $this->assertSame('own_address', $c->block(self::HOST, 600, 'oops')['error']);
        $this->assertSame('hub_address', $c->block('198.51.100.10', 600, 'oops')['error']);
        $this->assertSame([], $this->fw->held);
    }

    public function test_caps_bound_a_flood(): void
    {
        $c = $this->controller();
        $events = [];

        for ($i = 1; $i <= 30; $i++) {
            $events[] = $this->alert("203.0.113.{$i}");
        }

        $summary = $c->enforce($this->config('enforce', true, ['ips_max_new_per_cycle' => 10]), $events);

        $this->assertSame(10, $summary['blocked']);
        $this->assertSame(20, $summary['capped']);
        $this->assertCount(10, $this->fw->held);
    }

    public function test_failed_apply_is_retried_and_reported(): void
    {
        $c = $this->controller();
        $this->fw->fail = 'com_apple_anchor_missing';
        $c->enforce($this->config(), [$this->alert('203.0.113.9')]);

        $status = $c->status($this->config());
        $this->assertSame('degraded', $status['state']);
        $this->assertSame('com_apple_anchor_missing', $status['firewall']['last_error']);

        $this->fw->fail = null;
        $this->now += 15;
        $c->enforce($this->config(), []);

        $this->assertSame(['203.0.113.9'], $this->fw->held, 'a failed converge is not cached as done');
        $this->assertNull($c->status($this->config())['firewall']['last_error']);
    }

    public function test_unchanged_set_is_not_reapplied_every_cycle(): void
    {
        $c = $this->controller();
        $c->enforce($this->config(), [$this->alert('203.0.113.9')]);
        $applies = $this->fw->applies;

        $this->now += 15;
        $c->enforce($this->config(), []);

        $this->assertSame($applies, $this->fw->applies);
    }

    public function test_drift_is_repaired_after_the_verify_interval(): void
    {
        $c = $this->controller();
        $c->enforce($this->config(), [$this->alert('203.0.113.9')]);
        $this->fw->held = []; // pf.conf reloaded by the OS, say

        $this->now += 61;
        $c->enforce($this->config(), []);

        $this->assertSame(['203.0.113.9'], $this->fw->held);
    }

    public function test_hub_removal_lifts_hub_blocks_only(): void
    {
        $c = $this->controller();
        $c->enforce($this->config() + ['blocked_ips' => [['ip' => '203.0.113.77']]], [$this->alert('203.0.113.9')]);
        $this->assertSame(['203.0.113.77', '203.0.113.9'], $this->fw->held);

        $this->now += 15;
        $c->enforce($this->config() + ['blocked_ips' => []], []);

        $this->assertSame(['203.0.113.9'], $this->fw->held);
    }

    public function test_every_enforced_block_lands_in_the_edr_ledger_and_closes_there(): void
    {
        $ledger = new EdrActionLedger($this->dir . '/ledger.sqlite');
        $c = $this->controller($ledger);
        $c->enforce($this->config('enforce', true, ['ips_block_ttl' => 300]), [$this->alert('203.0.113.9')]);

        $rows = $ledger->applied('block_ip');
        $this->assertCount(1, $rows);
        $this->assertSame('203.0.113.9', $rows[0]['target']['ip']);
        $this->assertSame('ips-policy', $rows[0]['requested_by']);

        $this->now += 301;
        $c->enforce($this->config(), []);

        $this->assertSame([], $ledger->applied('block_ip'));
        $this->assertSame(EdrActionLedger::STATE_EXPIRED, $ledger->find($rows[0]['action_id'])['state']);
        $ledger->close();
    }

    public function test_new_blocks_carry_the_process_behind_the_flow(): void
    {
        $attributor = fn (array $alerts) => ['alerts' => array_map(fn ($a) => $a + ['edr_attribution' => [
            'confidence' => 'unique', 'reason' => 'matched',
            'processes' => [['path' => '/tmp/.x/beacon', 'pids' => [4242]]],
        ]], $alerts)];

        $c = $this->controller(null, $attributor);
        $c->enforce($this->config(), [$this->alert(self::HOST, 1, '203.0.113.50')]);

        $block = $c->status($this->config())['blocks'][0];
        $this->assertSame('outbound', $block['direction']);
        $this->assertSame('/tmp/.x/beacon', $block['process']['processes'][0]['path']);
        $this->assertSame('/tmp/.x/beacon', $c->status($this->config())['recent'][0]['process']['processes'][0]['path']);
    }

    public function test_state_file_is_world_readable_for_the_consoles(): void
    {
        $this->controller()->enforce($this->config('observe'), [$this->alert('203.0.113.9')]);

        $this->assertSame('0644', substr(sprintf('%o', fileperms($this->dir . '/state.json')), -4));
    }
}
