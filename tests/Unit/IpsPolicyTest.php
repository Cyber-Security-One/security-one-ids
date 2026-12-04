<?php

namespace Tests\Unit;

use App\Services\Ips\IpsPolicy;
use App\Services\Ips\IpsSafetyGuard;
use PHPUnit\Framework\TestCase;

/**
 * Events are shaped like this host's eve.json, not like the schema: a passive
 * Suricata reports converted drop rules as `alert` with `action: allowed`, and
 * that is the shape the old enforcer never acted on.
 */
class IpsPolicyTest extends TestCase
{
    private const HOST = '192.168.1.114';

    private function guard(array $allow = []): IpsSafetyGuard
    {
        return new IpsSafetyGuard([self::HOST], ['198.51.100.10'], $allow);
    }

    private function alert(string $src, string $dst, int $severity = 1, array $alert = [], string $type = 'alert'): array
    {
        return [
            'timestamp' => '2026-12-04T11:35:17.716269+0800',
            'event_type' => $type,
            'src_ip' => $src,
            'src_port' => 44321,
            'dest_ip' => $dst,
            'dest_port' => 443,
            'proto' => 'TCP',
            'alert' => $alert + [
                'action' => 'allowed',
                'signature_id' => 2024897,
                'signature' => 'ET MALWARE Observed C2 Domain in TLS SNI',
                'category' => 'A Network Trojan was detected',
                'severity' => $severity,
            ],
        ];
    }

    public function test_default_stage_is_observe_and_nothing_enforces(): void
    {
        $policy = IpsPolicy::fromHubConfig(['ips_enabled' => true, 'addons' => ['suricata_mode' => 'ips']]);

        $this->assertSame('observe', $policy->stage());
        $this->assertFalse($policy->enforces());
        $this->assertFalse($policy->enforcesSource('ips'));
        $this->assertFalse($policy->enforcesSource('hub'));
        $this->assertFalse($policy->enforcesSource('edr'));
        $this->assertTrue($policy->enforcesSource('manual'), 'an operator clicking block is not observation');
    }

    public function test_enforce_needs_both_hub_switches_and_the_stage(): void
    {
        $base = ['addons' => ['suricata_mode' => 'ips', 'ips_stage' => 'enforce']];

        $this->assertFalse(IpsPolicy::fromHubConfig($base)->enforces());
        $this->assertFalse(IpsPolicy::fromHubConfig(['ips_enabled' => true, 'addons' => ['ips_stage' => 'enforce']])->enforces());
        $this->assertTrue(IpsPolicy::fromHubConfig($base + ['ips_enabled' => true])->enforces());
        // A truthy string is not the Hub saying yes.
        $this->assertFalse(IpsPolicy::fromHubConfig($base + ['ips_enabled' => 'true'])->enforces());
    }

    public function test_unknown_stage_falls_back_to_observe(): void
    {
        $this->assertSame('observe', (new IpsPolicy(['stage' => 'ENFORCE!!']))->stage());
    }

    public function test_passive_alert_is_acted_on(): void
    {
        $v = (new IpsPolicy())->evaluate($this->alert('203.0.113.9', self::HOST), $this->guard());

        $this->assertNotNull($v, 'action=allowed is how a passive Suricata reports a drop rule');
        $this->assertSame('203.0.113.9', $v['peer']);
        $this->assertSame('inbound', $v['direction']);
        $this->assertSame(1, $v['hits_needed']);
        $this->assertFalse($v['inline']);
    }

    public function test_outbound_alert_blocks_the_destination_not_this_host(): void
    {
        $v = (new IpsPolicy())->evaluate($this->alert(self::HOST, '203.0.113.50'), $this->guard());

        $this->assertSame('203.0.113.50', $v['peer']);
        $this->assertSame('outbound', $v['direction']);
        $this->assertSame(self::HOST, $v['local']);
    }

    public function test_severity_grades_the_threshold(): void
    {
        $policy = new IpsPolicy(['sev2_hits' => 7]);

        $this->assertSame(7, $policy->evaluate($this->alert('203.0.113.9', self::HOST, 2), $this->guard())['hits_needed']);
        $this->assertNull($policy->evaluate($this->alert('203.0.113.9', self::HOST, 3), $this->guard()));
        $this->assertSame(20, (new IpsPolicy(['max_severity' => 3]))->evaluate($this->alert('203.0.113.9', self::HOST, 3), $this->guard())['hits_needed']);
    }

    public function test_inline_drop_blocks_on_first_hit_at_any_severity(): void
    {
        $policy = new IpsPolicy(['max_severity' => 1]);

        $drop = $policy->evaluate($this->alert('203.0.113.9', self::HOST, 3, [], 'drop'), $this->guard());
        $blocked = $policy->evaluate($this->alert('203.0.113.9', self::HOST, 3, ['action' => 'blocked']), $this->guard());

        $this->assertSame(1, $drop['hits_needed']);
        $this->assertTrue($blocked['inline']);
    }

    public function test_decoder_anomalies_and_noise_categories_never_block(): void
    {
        $policy = new IpsPolicy();

        $this->assertNull($policy->evaluate($this->alert('203.0.113.9', self::HOST, 1, ['signature' => 'SURICATA STREAM Packet with invalid ack']), $this->guard()));
        $this->assertNull($policy->evaluate($this->alert('203.0.113.9', self::HOST, 1, ['category' => 'Not Suspicious Traffic']), $this->guard()));
        $this->assertNull((new IpsPolicy(['ignored_sids' => [2024897]]))->evaluate($this->alert('203.0.113.9', self::HOST), $this->guard()));
    }

    /** The exact line this host logs, twice a second. */
    public function test_resolver_answer_is_never_grounds_to_block(): void
    {
        $event = $this->alert('8.8.8.8', self::HOST, 2, [
            'signature_id' => 1620,
            'signature' => 'BAD TRAFFIC Non-Standard IP protocol',
            'category' => 'Detection of a non-standard protocol or event',
        ]);

        $this->assertNull((new IpsPolicy())->evaluate($event, $this->guard()));
    }

    public function test_guarded_peers_are_refused(): void
    {
        $policy = new IpsPolicy();

        $this->assertNull($policy->evaluate($this->alert('198.51.100.10', self::HOST), $this->guard()), 'hub');
        $this->assertNull($policy->evaluate($this->alert('203.0.113.9', self::HOST), $this->guard(['203.0.113.0/24'])), 'allowlist');
        $this->assertNull($policy->evaluate($this->alert('10.0.0.5', self::HOST), $this->guard()), 'both ends local');
    }

    public function test_non_alert_events_are_ignored(): void
    {
        $this->assertNull((new IpsPolicy())->evaluate(['event_type' => 'flow', 'src_ip' => '203.0.113.9', 'dest_ip' => self::HOST], $this->guard()));
    }

    /** Measured on this host: each of these would have blocked a non-attacker. */
    public function test_measured_noise_is_ignored(): void
    {
        $policy = new IpsPolicy();

        foreach ([620, 1620, 2506, 2101201] as $sid) {
            $this->assertNull($policy->evaluate($this->alert('203.0.113.9', self::HOST, 1, ['signature_id' => $sid]), $this->guard()), "sid {$sid}");
        }

        $this->assertNull($policy->evaluate($this->alert(self::HOST, '13.107.42.14', 1, [
            'signature' => 'ET CHAT Skype User-Agent detected', 'category' => 'Potential Corporate Privacy Violation',
        ]), $this->guard()), 'a sev-1 policy rule is not an attack');

        $this->assertNull((new IpsPolicy(['ignored_sids' => [1]]))->evaluate(
            $this->alert('203.0.113.9', self::HOST, 1, ['signature_id' => 1620]), $this->guard()
        ), 'the Hub list adds to the measured noise, it does not replace it');
    }

    public function test_any_resolver_answer_is_not_the_attacker(): void
    {
        // 168.95.192.1 is HiNet's resolver; no static list can know them all.
        $event = $this->alert('168.95.192.1', self::HOST, 1);
        $event['src_port'] = 53;

        $this->assertNull((new IpsPolicy())->evaluate($event, $this->guard()));
    }

    public function test_reputation_feed_blocks_on_first_hit(): void
    {
        $v = (new IpsPolicy())->evaluate($this->alert('203.0.113.9', self::HOST, 2, [
            'signature' => 'ET DROP Spamhaus DROP Listed Traffic Inbound group 15', 'category' => 'Misc Attack',
        ]), $this->guard());

        $this->assertSame(1, $v['hits_needed']);
        $this->assertTrue($v['reputation']);
    }
}

