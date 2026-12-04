<?php

namespace App\Services\Ips;

/**
 * Decides which addresses the IPS must never block, whoever asks.
 *
 * Every outage the old macOS enforcer caused had the same shape: an address the
 * host depends on went into the drop table. The host's own LAN address because
 * interface discovery missed it; Google DNS and Cloudflare because ET Open fires
 * severity-2 alerts on their ordinary traffic. Each one took the machine off the
 * network until someone rebooted it.
 *
 * So refusal is not left to the policy. The policy decides what is suspicious;
 * this decides what is survivable, and it sits in front of every path that adds
 * a block — automatic, Hub-issued and operator-entered alike.
 *
 * Private ranges are refused for automatic blocks and allowed for manual ones.
 * An alert about a LAN peer is far more often a misread flow than a real
 * attacker, but an operator who types a LAN address into the console has looked
 * at it. The host's own addresses, loopback, the Hub and the resolvers are
 * refused for everyone: there is no reading of those that ends well.
 */
final class IpsSafetyGuard
{
    /** Public resolvers the host may be pointed at. Blocking one is DNS death. */
    public const RESOLVERS = [
        '8.8.8.8', '8.8.4.4',
        '1.1.1.1', '1.0.0.1',
        '9.9.9.9', '149.112.112.112',
        '208.67.222.222', '208.67.220.220',
        '2001:4860:4860::8888', '2001:4860:4860::8844',
        '2606:4700:4700::1111', '2606:4700:4700::1001',
    ];

    /** @var array<string, true> */
    private array $own = [];

    /** @var array<string, true> */
    private array $hub = [];

    /** @var array<int, array{net:string, bits:int, raw:string}> */
    private array $allow = [];

    /**
     * @param array<int, string> $ownAddresses this host's addresses
     * @param array<int, string> $hubAddresses the Hub's resolved addresses
     * @param array<int, mixed>  $allowlist    IPs or CIDRs, or {ip|cidr, note}
     */
    public function __construct(array $ownAddresses = [], array $hubAddresses = [], array $allowlist = [])
    {
        foreach ($ownAddresses as $ip) {
            if (is_string($ip) && ($n = self::normalize($ip)) !== null) {
                $this->own[$n] = true;
            }
        }

        foreach ($hubAddresses as $ip) {
            if (is_string($ip) && ($n = self::normalize($ip)) !== null) {
                $this->hub[$n] = true;
            }
        }

        foreach ($allowlist as $entry) {
            $raw = is_array($entry) ? (string) ($entry['cidr'] ?? $entry['ip'] ?? '') : (is_string($entry) ? $entry : '');
            $parsed = self::parseCidr(trim($raw));

            if ($parsed !== null) {
                $this->allow[] = $parsed + ['raw' => trim($raw)];
            }
        }
    }

    /**
     * The guard for this machine: its interfaces, the Hub, and the allowlist.
     *
     * @param array<int, mixed> $allowlist
     */
    public static function forHost(array $allowlist, ?string $hubUrl): self
    {
        $own = [];

        if (function_exists('net_get_interfaces')) {
            foreach ((array) @net_get_interfaces() as $iface) {
                foreach ((array) ($iface['unicast'] ?? []) as $addr) {
                    if (!empty($addr['address']) && is_string($addr['address'])) {
                        // Scoped IPv6 arrives as fe80::1%en0.
                        $own[] = explode('%', $addr['address'])[0];
                    }
                }
            }
        }

        $hub = [];
        $host = $hubUrl ? parse_url($hubUrl, PHP_URL_HOST) : null;

        if (is_string($host) && $host !== '') {
            if (filter_var($host, FILTER_VALIDATE_IP)) {
                $hub[] = $host;
            } else {
                foreach ((array) @gethostbynamel($host) as $ip) {
                    $hub[] = $ip;
                }

                foreach ((array) @dns_get_record($host, DNS_AAAA) as $record) {
                    if (!empty($record['ipv6'])) {
                        $hub[] = $record['ipv6'];
                    }
                }
            }
        }

        return new self($own, $hub, $allowlist);
    }

    /**
     * Why this address must not be blocked, or null when it may be.
     */
    public function refusal(string $ip, bool $allowPrivate = false): ?string
    {
        $n = self::normalize($ip);

        if ($n === null) {
            return 'not_an_ip_address';
        }

        if (isset($this->own[$n])) {
            return 'own_address';
        }

        if (isset($this->hub[$n])) {
            return 'hub_address';
        }

        if (in_array($n, array_map([self::class, 'normalize'], self::RESOLVERS), true)) {
            return 'public_resolver';
        }

        if ($this->allowlisted($n) !== null) {
            return 'allowlisted';
        }

        if (self::isLoopbackOrUnspecified($n)) {
            return 'loopback_or_unspecified';
        }

        if (self::isMulticastOrLinkLocal($n)) {
            return 'multicast_or_link_local';
        }

        if (!$allowPrivate && !self::isGlobal($n)) {
            return 'private_or_reserved';
        }

        return null;
    }

    /** The allowlist entry covering this address, if any. */
    public function allowlisted(string $ip): ?string
    {
        $packed = @inet_pton($ip);

        if ($packed === false) {
            return null;
        }

        foreach ($this->allow as $entry) {
            if (self::inNet($packed, $entry['net'], $entry['bits'])) {
                return $entry['raw'];
            }
        }

        return null;
    }

    /**
     * Whether an address is one of ours or private — the "local end" of a flow
     * when deciding which side of an alert to block.
     */
    public function isLocal(string $ip): bool
    {
        $n = self::normalize($ip);

        return $n !== null && (isset($this->own[$n]) || !self::isGlobal($n) || self::isLoopbackOrUnspecified($n));
    }

    public static function normalize(string $ip): ?string
    {
        $ip = trim($ip);
        $packed = @inet_pton($ip);

        if ($packed === false) {
            return null;
        }

        // IPv4-mapped IPv6 (::ffff:1.2.3.4) is the IPv4 address.
        if (strlen($packed) === 16 && str_starts_with($packed, str_repeat("\0", 10) . "\xff\xff")) {
            return inet_ntop(substr($packed, 12));
        }

        return inet_ntop($packed) ?: null;
    }

    private static function isGlobal(string $ip): bool
    {
        return filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false
            // filter_var does not treat CGNAT as private, and it is.
            && !self::inCidr($ip, '100.64.0.0/10')
            && !self::inCidr($ip, 'fc00::/7');
    }

    private static function isLoopbackOrUnspecified(string $ip): bool
    {
        return self::inCidr($ip, '127.0.0.0/8') || self::inCidr($ip, '0.0.0.0/8')
            || $ip === '::1' || $ip === '::';
    }

    private static function isMulticastOrLinkLocal(string $ip): bool
    {
        return self::inCidr($ip, '224.0.0.0/4') || self::inCidr($ip, '169.254.0.0/16')
            || self::inCidr($ip, '255.255.255.255/32')
            || self::inCidr($ip, 'ff00::/8') || self::inCidr($ip, 'fe80::/10');
    }

    private static function inCidr(string $ip, string $cidr): bool
    {
        $packed = @inet_pton($ip);
        $net = self::parseCidr($cidr);

        return $packed !== false && $net !== null && self::inNet($packed, $net['net'], $net['bits']);
    }

    /** @return array{net:string, bits:int}|null */
    private static function parseCidr(string $cidr): ?array
    {
        if ($cidr === '') {
            return null;
        }

        [$addr, $bits] = array_pad(explode('/', $cidr, 2), 2, null);
        $packed = @inet_pton((string) $addr);

        if ($packed === false) {
            return null;
        }

        $max = strlen($packed) * 8;
        $bits = $bits === null ? $max : (ctype_digit((string) $bits) ? (int) $bits : -1);

        if ($bits < 0 || $bits > $max) {
            return null;
        }

        return ['net' => $packed, 'bits' => $bits];
    }

    private static function inNet(string $packed, string $net, int $bits): bool
    {
        if (strlen($packed) !== strlen($net)) {
            return false;
        }

        $bytes = intdiv($bits, 8);
        $rest = $bits % 8;

        if ($bytes > 0 && substr($packed, 0, $bytes) !== substr($net, 0, $bytes)) {
            return false;
        }

        if ($rest === 0) {
            return true;
        }

        $mask = (0xff << (8 - $rest)) & 0xff;

        return (ord($packed[$bytes]) & $mask) === (ord($net[$bytes]) & $mask);
    }
}
