<?php

namespace Tests\Unit;

use App\Services\Ips\IpsSafetyGuard;
use PHPUnit\Framework\TestCase;

/**
 * Each refusal here is an outage the old enforcer caused or could have.
 */
class IpsSafetyGuardTest extends TestCase
{
    private function guard(array $allow = []): IpsSafetyGuard
    {
        return new IpsSafetyGuard(['192.168.50.77', '203.0.113.200', 'fe80::1'], ['198.51.100.10', '2001:db8::10'], $allow);
    }

    public function test_the_host_itself_is_refused_even_when_private_is_allowed(): void
    {
        // 192.168.50.77 is the address the old enforcer actually blocked.
        $this->assertSame('own_address', $this->guard()->refusal('192.168.50.77', allowPrivate: true));
        $this->assertSame('own_address', $this->guard()->refusal('203.0.113.200'));
    }

    public function test_hub_and_resolvers_are_refused(): void
    {
        $this->assertSame('hub_address', $this->guard()->refusal('198.51.100.10'));
        $this->assertSame('hub_address', $this->guard()->refusal('2001:DB8::10'), 'IPv6 compared normalized');

        foreach (['8.8.8.8', '1.1.1.1', '9.9.9.9', '2606:4700:4700::1111'] as $resolver) {
            $this->assertSame('public_resolver', $this->guard()->refusal($resolver), $resolver);
        }
    }

    public function test_private_ranges_refused_for_automatic_blocks_only(): void
    {
        foreach (['10.1.2.3', '172.16.5.5', '192.168.1.50', '100.64.1.1', 'fd00::5'] as $ip) {
            $this->assertSame('private_or_reserved', $this->guard()->refusal($ip), $ip);
            $this->assertNull($this->guard()->refusal($ip, allowPrivate: true), $ip);
        }
    }

    public function test_loopback_multicast_link_local_are_refused_for_everyone(): void
    {
        foreach (['127.0.0.1', '0.0.0.0', '::1', '224.0.0.251', '169.254.1.1', 'ff02::1', 'fe80::99', '255.255.255.255'] as $ip) {
            $this->assertNotNull($this->guard()->refusal($ip, allowPrivate: true), $ip);
        }
    }

    public function test_ipv4_mapped_ipv6_is_the_ipv4_address(): void
    {
        $this->assertSame('8.8.8.8', IpsSafetyGuard::normalize('::ffff:8.8.8.8'));
        $this->assertSame('public_resolver', $this->guard()->refusal('::ffff:8.8.8.8'));
    }

    public function test_allowlist_takes_ips_cidrs_and_annotated_entries(): void
    {
        $g = $this->guard(['203.0.113.0/25', ['cidr' => '2001:db8:aa::/48', 'note' => 'partner'], ['ip' => '192.0.2.7'], 'garbage', '1.2.3.4/33']);

        $this->assertSame('allowlisted', $g->refusal('203.0.113.5'));
        $this->assertNull($g->refusal('203.0.113.129'), '/25 stops at .127');
        $this->assertSame('allowlisted', $g->refusal('2001:db8:aa:1::5'));
        $this->assertSame('allowlisted', $g->refusal('192.0.2.7'));
    }

    public function test_public_peers_are_blockable(): void
    {
        $this->assertNull($this->guard()->refusal('203.0.113.9'));
        $this->assertNull($this->guard()->refusal('2001:db8:1::9'));
        $this->assertSame('not_an_ip_address', $this->guard()->refusal("1.2.3.4'; Remove-Item C:\\"));
    }
}
