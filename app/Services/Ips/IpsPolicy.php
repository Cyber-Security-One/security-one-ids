<?php

namespace App\Services\Ips;

/**
 * Turns a Suricata event into "block this peer, after this many hits" — or into
 * nothing.
 *
 * Why this exists rather than "block every drop event": on macOS, and on
 * Windows without an inline-capable build, Suricata runs passively, and a
 * passive Suricata never emits `event_type: drop`. The rules are converted to
 * `drop` in IPS mode, so they still fire, but they fire as alerts with
 * `alert.action: allowed`. The old enforcer waited for drop events that could
 * not occur, so the macOS IPS blocked nothing, ever.
 *
 * Blocking every alert instead is what it did before that, and it bricked
 * hosts: ET Open fires severity-2 on ordinary CDN and resolver traffic. So the
 * decision is graded by severity, the way EDR rules are graded by stage:
 *
 *  - an inline drop, or severity 1: block on the first hit
 *  - severity 2: block once the same peer reaches a threshold inside a window
 *  - severity 3 and above: never, unless the Hub raises the ceiling
 *
 * Decoder and stream anomalies (`SURICATA ...`) are never grounds to block.
 * Watching one direction of a flow produces them by the thousand, and they
 * describe the sensor's view of the packet, not the peer's intent.
 *
 * And the stage gates the whole thing, as it does for every EDR rule: in
 * `observe` and `alert` the IPS decides and records what it would have done,
 * and only `enforce` reaches the firewall.
 */
final class IpsPolicy
{
    public const STAGE_OBSERVE = 'observe';
    public const STAGE_ALERT = 'alert';
    public const STAGE_ENFORCE = 'enforce';

    /**
     * Observe until the Hub says otherwise, for every source but the console.
     *
     * The rewrite changes what reaches the firewall on macOS and Windows from
     * effectively nothing to real blocks, on hosts that have never had them.
     * That is the moment the EDR rules went through with 13 false positives
     * out of 13, so the IPS gets the same treatment: it decides, records what
     * it would have blocked and why, and touches nothing until an operator has
     * read that record and sets `addons.ips_stage = enforce`.
     */
    public const DEFAULT_STAGE = self::STAGE_OBSERVE;

    /**
     * Categories that describe traffic, not an adversary.
     *
     * The last three were added after replaying 1.2 hours of this host's real
     * eve.json (160,561 alerts) through the policy: they were among the
     * sources of 121 would-be blocks, and they include a severity-1 "ET CHAT
     * Skype User-Agent detected" that would have blocked a Microsoft endpoint
     * on its first hit.
     */
    public const DEFAULT_IGNORED_CATEGORIES = [
        'Generic Protocol Command Decode',
        'Not Suspicious Traffic',
        'Unknown Traffic',
        'Potentially Bad Traffic',
        'Misc activity',
        'Detection of a non-standard protocol or event',
        'Potential Corporate Privacy Violation',
        'Device Retrieving External IP Address Detected',
    ];

    /**
     * Rule families that report what traffic is, never who is attacking:
     * decoder and stream anomalies, and ET's informational families.
     */
    public const IGNORED_SIGNATURE_PREFIXES = [
        'SURICATA ', 'ET INFO ', 'ET POLICY ', 'ET CHAT ', 'ET GAMES ', 'ET USER_AGENTS ', 'ET HUNTING ',
    ];

    /**
     * Rules measured as noise on a real host, always ignored; the Hub's
     * `ips_ignored_sids` adds to these rather than replacing them.
     *
     *   1620     BAD TRAFFIC Non-Standard IP protocol — 979 distinct peers in
     *            1.2h, led by ordinary DNS answers: 168.95.192.1 (HiNet's
     *            resolver) and Google. Blocking it is DNS death.
     *   2506     WEB-MISC SSLv3 invalid timestamp attempt — a 2002-era rule
     *            that fires on modern TLS clients; 92 peers, mostly consumer
     *            addresses visiting the web server.
     *   2101201  GPL WEB_SERVER 403 Forbidden — fires on our own 403s, so it
     *            would block every visitor the WAF already refused, twice.
     *   620      SCAN Proxy Port 8080 attempt — matches any connection to
     *            8080. The host serves 8080, and its top four "scanners" were
     *            steady ~2,500/hour clients of 8080, 443 and 8083, all three
     *            of which it serves.
     */
    public const NOISE_SIDS = [620, 1620, 2506, 2101201];

    /**
     * Reputation feeds: the rule *is* the verdict that the address is hostile,
     * so one hit is enough at any severity the policy acts on.
     */
    public const REPUTATION_PREFIXES = ['ET DROP ', 'ET CINS ', 'ET COMPROMISED ', 'ET DSHIELD ', 'ET 3CORESec '];

    private bool $enabled;
    private string $stage;
    private int $ttl;
    private int $maxSeverity;
    /** @var array<int, int> severity => hits needed */
    private array $hitsNeeded;
    private int $window;
    private int $maxBlocks;
    private int $maxNewPerCycle;
    /** @var array<string, true> */
    private array $ignoredCategories = [];
    /** @var array<int, true> */
    private array $ignoredSids = [];
    /** @var array<int, mixed> */
    private array $allowlist;

    public function __construct(array $settings = [])
    {
        $this->enabled = (bool) ($settings['enabled'] ?? false);
        $stage = (string) ($settings['stage'] ?? self::DEFAULT_STAGE);
        $this->stage = in_array($stage, [self::STAGE_OBSERVE, self::STAGE_ALERT, self::STAGE_ENFORCE], true)
            ? $stage
            : self::STAGE_OBSERVE;
        $this->ttl = self::clamp($settings['ttl'] ?? 3600, 60, 30 * 86400);
        $this->maxSeverity = self::clamp($settings['max_severity'] ?? 2, 1, 3);
        $this->hitsNeeded = [
            1 => 1,
            2 => self::clamp($settings['sev2_hits'] ?? 5, 1, 1000),
            3 => self::clamp($settings['sev3_hits'] ?? 20, 1, 1000),
        ];
        $this->window = self::clamp($settings['window'] ?? 600, 10, 86400);
        $this->maxBlocks = self::clamp($settings['max_blocks'] ?? 2000, 1, 20000);
        $this->maxNewPerCycle = self::clamp($settings['max_new_per_cycle'] ?? 100, 1, 5000);

        foreach ((array) ($settings['ignored_categories'] ?? self::DEFAULT_IGNORED_CATEGORIES) as $category) {
            if (is_string($category) && $category !== '') {
                $this->ignoredCategories[strtolower($category)] = true;
            }
        }

        foreach (array_merge(self::NOISE_SIDS, (array) ($settings['ignored_sids'] ?? [])) as $sid) {
            if (is_numeric($sid)) {
                $this->ignoredSids[(int) $sid] = true;
            }
        }

        $this->allowlist = array_values((array) ($settings['allowlist'] ?? []));
    }

    /**
     * The policy the Hub asked for.
     *
     * Automatic blocking needs both switches the old enforcer gated on —
     * `ips_enabled` and `addons.suricata_mode = ips` — so nothing about this
     * rewrite turns blocking on for a host whose operator never did.
     */
    public static function fromHubConfig(array $config): self
    {
        $addons = is_array($config['addons'] ?? null) ? $config['addons'] : [];

        return new self([
            'enabled' => ($config['ips_enabled'] ?? false) === true
                && ($addons['suricata_mode'] ?? 'ids') === 'ips',
            'stage' => $addons['ips_stage'] ?? self::DEFAULT_STAGE,
            'ttl' => $addons['ips_block_ttl'] ?? 3600,
            'max_severity' => $addons['ips_max_severity'] ?? 2,
            'sev2_hits' => $addons['ips_sev2_threshold'] ?? 5,
            'sev3_hits' => $addons['ips_sev3_threshold'] ?? 20,
            'window' => $addons['ips_window_seconds'] ?? 600,
            'max_blocks' => $addons['ips_max_blocks'] ?? 2000,
            'max_new_per_cycle' => $addons['ips_max_new_per_cycle'] ?? 100,
            'ignored_categories' => is_array($addons['ips_ignored_categories'] ?? null)
                ? $addons['ips_ignored_categories']
                : self::DEFAULT_IGNORED_CATEGORIES,
            'ignored_sids' => is_array($addons['ips_ignored_sids'] ?? null) ? $addons['ips_ignored_sids'] : [],
            'allowlist' => is_array($addons['ips_allowlist'] ?? null) ? $addons['ips_allowlist'] : [],
        ]);
    }

    /**
     * What this event argues for.
     *
     * Returns null when the event is not grounds to block anyone, otherwise the
     * peer to block and how many hits inside the window that takes. The caller
     * counts; this stays pure so it can be tested against real eve lines.
     *
     * @return array{peer:string, direction:string, hits_needed:int, severity:int, sid:?int,
     *               signature:string, category:string, inline:bool, local:?string}|null
     */
    public function evaluate(array $event, IpsSafetyGuard $guard): ?array
    {
        $type = (string) ($event['event_type'] ?? '');

        if ($type !== 'alert' && $type !== 'drop') {
            return null;
        }

        $alert = is_array($event['alert'] ?? null) ? $event['alert'] : [];
        $signature = (string) ($alert['signature'] ?? '');
        $category = (string) ($alert['category'] ?? '');
        $sid = isset($alert['signature_id']) ? (int) $alert['signature_id'] : null;
        $severity = isset($alert['severity']) ? (int) $alert['severity'] : 3;

        foreach (self::IGNORED_SIGNATURE_PREFIXES as $prefix) {
            if (str_starts_with($signature, $prefix)) {
                return null;
            }
        }

        if ($sid !== null && isset($this->ignoredSids[$sid])) {
            return null;
        }

        if ($category !== '' && isset($this->ignoredCategories[strtolower($category)])) {
            return null;
        }

        // Suricata already dropped it inline; blocking the peer for the TTL
        // stops the retries reaching the inspector at all.
        $inline = $type === 'drop' || ($alert['action'] ?? null) === 'blocked';

        if (!$inline && $severity > $this->maxSeverity) {
            return null;
        }

        $src = (string) ($event['src_ip'] ?? '');
        $dst = (string) ($event['dest_ip'] ?? '');

        if ($src === '' || $dst === '') {
            return null;
        }

        // Block the far end. The old enforcer always took src_ip, which for an
        // outbound alert — malware reaching its C2 — is this host, so the guard
        // refused it and the callback was never blocked.
        $srcLocal = $guard->isLocal($src);
        $dstLocal = $guard->isLocal($dst);

        if ($srcLocal && !$dstLocal) {
            [$peer, $local, $direction] = [$dst, $src, 'outbound'];
        } elseif ($dstLocal && !$srcLocal) {
            [$peer, $local, $direction] = [$src, $dst, 'inbound'];
        } elseif (!$srcLocal && !$dstLocal) {
            // Neither end is ours: traffic this host only overhears. The
            // conventional reading is that the source is the actor.
            [$peer, $local, $direction] = [$src, null, 'transit'];
        } else {
            // Both ends local. Nothing here a host firewall should cut.
            return null;
        }

        if ($guard->refusal($peer) !== null) {
            return null;
        }

        // A peer talking to us from port 53 is a resolver answering. Whatever
        // the rule thought of the answer, the resolver is not the attacker,
        // and the guard's static list cannot know every ISP's resolver.
        $peerPort = (int) ($peer === $src ? ($event['src_port'] ?? 0) : ($event['dest_port'] ?? 0));

        if ($peerPort === 53 && $peer === $src) {
            return null;
        }

        $reputation = false;

        foreach (self::REPUTATION_PREFIXES as $prefix) {
            if (str_starts_with($signature, $prefix)) {
                $reputation = true;
                break;
            }
        }

        return [
            'peer' => (string) IpsSafetyGuard::normalize($peer),
            'direction' => $direction,
            'hits_needed' => ($inline || $reputation) ? 1 : $this->hitsNeeded[max(1, min(3, $severity))],
            'severity' => $severity,
            'sid' => $sid,
            'signature' => $signature,
            'category' => $category,
            'inline' => $inline,
            'reputation' => $reputation,
            'local' => $local,
        ];
    }

    public function enabled(): bool
    {
        return $this->enabled;
    }

    public function stage(): string
    {
        return $this->stage;
    }

    /** Whether automatic decisions reach the firewall. */
    public function enforces(): bool
    {
        return $this->enabled && $this->stage === self::STAGE_ENFORCE;
    }

    /**
     * Whether blocks from this source reach the firewall.
     *
     * The stage holds every automated source — Suricata, the Hub's list, a
     * Hub-issued EDR command. An operator blocking an address by hand in the
     * console is the one exception: that is a person's decision, made while
     * looking at the evidence, and an observe-mode console that silently did
     * nothing when asked to block would be worse than no button.
     */
    public function enforcesSource(string $source): bool
    {
        return match ($source) {
            'manual' => true,
            'ips' => $this->enforces(),
            default => $this->stage === self::STAGE_ENFORCE,
        };
    }

    public function ttl(): int
    {
        return $this->ttl;
    }

    public function window(): int
    {
        return $this->window;
    }

    public function maxBlocks(): int
    {
        return $this->maxBlocks;
    }

    public function maxNewPerCycle(): int
    {
        return $this->maxNewPerCycle;
    }

    /** @return array<int, mixed> */
    public function allowlist(): array
    {
        return $this->allowlist;
    }

    public function describe(): array
    {
        return [
            'enabled' => $this->enabled,
            'stage' => $this->stage,
            'enforces' => $this->enforces(),
            'ttl_seconds' => $this->ttl,
            'max_severity' => $this->maxSeverity,
            'hits_needed' => $this->hitsNeeded,
            'window_seconds' => $this->window,
            'max_blocks' => $this->maxBlocks,
        ];
    }

    private static function clamp(mixed $value, int $min, int $max): int
    {
        return max($min, min($max, is_numeric($value) ? (int) $value : $min));
    }
}
