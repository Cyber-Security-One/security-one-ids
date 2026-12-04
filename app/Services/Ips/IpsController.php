<?php

namespace App\Services\Ips;

use App\Services\Ips\Enforcers\IpsEnforcer;
use App\Services\Ips\Enforcers\PfEnforcer;
use App\Services\Ips\Enforcers\SuricataInlineEnforcer;
use App\Services\Ips\Enforcers\WindowsFirewallEnforcer;
use App\Services\Response\EdrActionLedger;
use Illuminate\Support\Facades\Log;

/**
 * The IPS control layer for hosts where Suricata cannot drop a packet itself.
 *
 * Suricata on macOS, and on Windows without a working inline build, only
 * watches. This is the half that acts: it reads what Suricata saw, decides
 * which peers have earned a block, and keeps the host firewall holding exactly
 * that set.
 *
 * It is also where the IPS becomes part of the EDR rather than beside it:
 *
 *  - Every block is an EDR response action. It is written to the same ledger
 *    as a process kill or a network isolation, with a deadline, so it shows in
 *    the same audit trail, is reported to the Hub the same way, and is undone
 *    by the same rollback timer if this loop ever stops running.
 *  - Every automatic block carries the process behind the flow, from
 *    SuricataCorrelator. "Blocked 203.0.113.9" is IPS; "blocked 203.0.113.9,
 *    which /tmp/.x was beaconing to" is the answer an EDR exists to give.
 *  - Automatic blocking follows the EDR rule stages. In observe and alert it
 *    records what it would have blocked and touches nothing; only enforce
 *    reaches the firewall.
 *
 * Block sources, and what gates each:
 *
 *   ips     automatic, from Suricata events   policy enabled + stage enforce
 *   hub     the Hub's blocked_ips list         always (operator intent)
 *   edr     a Hub-issued block_ip command      EdrResponder's gates
 *   manual  an operator in the console          always
 *
 * All four pass the safety guard, every cycle, not just when added: an
 * allowlist entry added today lifts a block placed yesterday.
 */
final class IpsController
{
    public const SOURCE_IPS = 'ips';
    public const SOURCE_HUB = 'hub';
    public const SOURCE_EDR = 'edr';
    public const SOURCE_MANUAL = 'manual';

    /** @var \Closure(array): IpsSafetyGuard */
    private \Closure $guardFactory;

    /** @var \Closure(): int */
    private \Closure $clock;

    /** @var (\Closure(array): array)|null alerts in, alerts with edr_attribution out */
    private ?\Closure $attributor;

    /** @var (\Closure(): array)|null the Hub config, when not read from disk */
    private ?\Closure $configLoader;

    public function __construct(
        private IpsStateStore $store,
        private IpsEnforcer $enforcer,
        private ?EdrActionLedger $ledger = null,
        ?\Closure $guardFactory = null,
        ?\Closure $clock = null,
        ?\Closure $attributor = null,
        ?\Closure $configLoader = null,
    ) {
        $this->configLoader = $configLoader;
        $this->guardFactory = $guardFactory
            ?? fn (array $allowlist): IpsSafetyGuard => IpsSafetyGuard::forHost($allowlist, (string) config('ids.waf_url', ''));
        $this->clock = $clock ?? fn (): int => time();
        $this->attributor = $attributor;
    }

    public static function forHost(?EdrActionLedger $ledger = null, ?\Closure $attributor = null): self
    {
        $runner = new ProcessCommandRunner();

        $enforcer = match (PHP_OS_FAMILY) {
            'Darwin' => new PfEnforcer($runner),
            'Windows' => new WindowsFirewallEnforcer($runner),
            default => new SuricataInlineEnforcer(),
        };

        return new self(new IpsStateStore(), $enforcer, $ledger, null, null, $attributor);
    }

    public function enforcer(): IpsEnforcer
    {
        return $this->enforcer;
    }

    public function store(): IpsStateStore
    {
        return $this->store;
    }

    /* ------------------------------------------------------------------ */
    /* The cycle                                                           */
    /* ------------------------------------------------------------------ */

    /**
     * One enforcement cycle: expire, learn from new events, follow the Hub's
     * list, then make the firewall match.
     *
     * @param array $config   the Hub config (waf_config.json)
     * @param array $events   new eve.json events since the last cycle
     */
    public function enforce(array $config, array $events): array
    {
        $policy = IpsPolicy::fromHubConfig($config);
        $now = ($this->clock)();
        $summary = ['events' => count($events), 'candidates' => 0, 'blocked' => 0, 'would_block' => 0,
            'refreshed' => 0, 'expired' => 0, 'hub' => 0, 'capped' => 0];

        $newBlocks = [];

        $this->store->mutate(function (array &$state) use ($policy, $config, $events, $now, &$summary, &$newBlocks) {
            $summary['expired'] = $this->expire($state, $now);
            $guard = ($this->guardFactory)($this->allowlist($state, $policy));

            $this->trimHits($state, $now, $policy->window());

            // Learning is always on. Below enforce, or with IPS switched off,
            // it produces would-block records and nothing else — which is the
            // evidence an operator needs before turning enforcement on.
            $newBlocks = $this->learn($state, $policy, $guard, $events, $now, $summary);

            $summary['hub'] = $this->followHub($state, $config, $guard, $now);

            $state['cycle'] = $summary + [
                'at' => $now,
                'policy' => $policy->describe(),
            ];
        });

        if ($newBlocks !== [] && $this->attributor !== null) {
            $this->attach($newBlocks);
        }

        $summary['firewall'] = $this->converge($policy);

        return $summary;
    }

    /**
     * Add hits from new events and turn the peers that crossed their threshold
     * into blocks (or, below enforce, into recorded would-blocks).
     *
     * @return array<string, array> the events behind newly created blocks, by peer
     */
    private function learn(array &$state, IpsPolicy $policy, IpsSafetyGuard $guard, array $events, int $now, array &$summary): array
    {
        $created = [];
        $active = count($state['blocks']);

        foreach ($events as $event) {
            if (!is_array($event)) {
                continue;
            }

            $verdict = $policy->evaluate($event, $guard);

            if ($verdict === null) {
                continue;
            }

            $summary['candidates']++;
            $peer = $verdict['peer'];
            $at = $this->eventTime($event) ?? $now;

            $state['hits'][$peer][] = $at;
            $hits = count(array_filter($state['hits'][$peer], fn ($t) => $t >= $now - $policy->window()));

            if (isset($state['blocks'][$peer])) {
                // Still attacking: keep it blocked for a full TTL from now.
                $block = &$state['blocks'][$peer];
                $block['hits'] = (int) ($block['hits'] ?? 0) + 1;
                $block['last_seen'] = $at;

                if (($block['source'] ?? '') === self::SOURCE_IPS && $policy->enforces()) {
                    $block['expires_at'] = max((int) $block['expires_at'], $now + $policy->ttl());
                    $summary['refreshed']++;
                }

                unset($block);
                continue;
            }

            if ($hits < $verdict['hits_needed']) {
                continue;
            }

            $entry = [
                'ip' => $peer,
                'source' => self::SOURCE_IPS,
                'reason' => $verdict['signature'] !== '' ? $verdict['signature'] : 'Suricata alert',
                'sid' => $verdict['sid'],
                'signature' => $verdict['signature'],
                'category' => $verdict['category'],
                'severity' => $verdict['severity'],
                'direction' => $verdict['direction'],
                'local' => $verdict['local'],
                'inline' => $verdict['inline'],
                'hits' => $hits,
                'created_at' => $now,
                'last_seen' => $at,
                'expires_at' => $now + $policy->ttl(),
                'process' => null,
            ];

            if (!$policy->enforces()) {
                unset($state['hits'][$peer]);

                // Once per peer per window. A peer firing a severity-1 rule
                // on every packet would otherwise fill the recent list alone
                // and push out everything an operator needs to compare.
                if ($now - (int) ($state['observed'][$peer] ?? 0) < $policy->window()) {
                    continue;
                }

                $state['observed'][$peer] = $now;
                $summary['would_block']++;
                IpsStateStore::remember($state, ['action' => 'would_block', 'stage' => $policy->stage()] + $entry);
                continue;
            }

            if ($active >= $policy->maxBlocks() || $summary['blocked'] >= $policy->maxNewPerCycle()) {
                $summary['capped']++;
                continue;
            }

            $entry['ledger_id'] = $this->recordInLedger($entry, 'ips-policy');
            $entry['ledger_state'] = $entry['ledger_id'] !== null ? EdrActionLedger::STATE_PENDING : null;
            $state['blocks'][$peer] = $entry;
            unset($state['hits'][$peer]);
            $created[$peer] = $event;
            $active++;
            $summary['blocked']++;

            IpsStateStore::remember($state, ['action' => 'blocked'] + $entry);
        }

        return $created;
    }

    /**
     * Mirror the Hub's blocked_ips into hub-sourced blocks.
     *
     * The Linux agent applies this list through BlockingService and iptables;
     * on macOS and Windows nothing did, so a Hub-wide block never reached
     * them.
     */
    private function followHub(array &$state, array $config, IpsSafetyGuard $guard, int $now): int
    {
        $listed = [];

        foreach ((array) ($config['blocked_ips'] ?? []) as $item) {
            $ip = is_array($item) ? (string) ($item['ip'] ?? '') : (is_string($item) ? $item : '');
            $n = IpsSafetyGuard::normalize($ip);

            if ($n === null || $guard->refusal($n, allowPrivate: true) !== null) {
                continue;
            }

            $listed[$n] = true;
            $existing = $state['blocks'][$n] ?? null;

            if ($existing !== null && ($existing['source'] ?? '') !== self::SOURCE_HUB) {
                continue;
            }

            $state['blocks'][$n] = [
                'ip' => $n,
                'source' => self::SOURCE_HUB,
                'reason' => is_array($item) ? (string) ($item['reason'] ?? 'Blocked by Hub') : 'Blocked by Hub',
                'created_at' => $existing['created_at'] ?? $now,
                // No local deadline. The Hub's list is the authority and lifts
                // the block by dropping the entry; a local expiry would only
                // be re-added on the next cycle.
                'expires_at' => null,
            ] + ($existing ?? []);
        }

        foreach ($state['blocks'] as $ip => $block) {
            if (($block['source'] ?? '') === self::SOURCE_HUB && !isset($listed[$ip])) {
                unset($state['blocks'][$ip]);
                IpsStateStore::remember($state, ['action' => 'unblocked', 'ip' => $ip, 'source' => self::SOURCE_HUB,
                    'reason' => 'removed from Hub list']);
            }
        }

        return count($listed);
    }

    private function expire(array &$state, int $now): int
    {
        $expired = 0;

        foreach ($state['blocks'] as $ip => $block) {
            $expires = $block['expires_at'] ?? null;

            if ($expires !== null && (int) $expires <= $now) {
                unset($state['blocks'][$ip]);
                $this->closeInLedger($block, EdrActionLedger::STATE_EXPIRED);
                IpsStateStore::remember($state, ['action' => 'expired', 'ip' => $ip,
                    'source' => $block['source'] ?? null, 'reason' => $block['reason'] ?? null]);
                $expired++;
            }
        }

        return $expired;
    }

    private function trimHits(array &$state, int $now, int $window): void
    {
        foreach ($state['observed'] as $ip => $at) {
            if ($now - (int) $at >= $window) {
                unset($state['observed'][$ip]);
            }
        }

        foreach ($state['hits'] as $ip => $times) {
            $kept = array_values(array_filter((array) $times, fn ($t) => is_numeric($t) && $t >= $now - $window));

            if ($kept === []) {
                unset($state['hits'][$ip]);
            } else {
                // A peer hammering us cannot grow this without bound.
                $state['hits'][$ip] = array_slice($kept, -1000);
            }
        }
    }

    /* ------------------------------------------------------------------ */
    /* Converging the firewall                                             */
    /* ------------------------------------------------------------------ */

    /**
     * Make the firewall hold exactly the set the state calls for.
     *
     * Serialized on its own lock and computed from the state *after* taking it,
     * so two converges racing — the loop and an operator's unblock — cannot
     * finish in the wrong order and leave the older set in the kernel.
     */
    public function converge(?IpsPolicy $policy = null, bool $force = false): array
    {
        if (!$this->enforcer->isSupported()) {
            return ['ok' => false, 'skipped' => true, 'error' => $this->enforcer->unsupportedReason()];
        }

        $lock = @fopen($this->store->path() . '.apply.lock', 'c');

        try {
            if ($lock !== false) {
                flock($lock, LOCK_EX);
            }

            $policy ??= IpsPolicy::fromHubConfig($this->hubConfig());
            $state = $this->store->read();
            $guard = ($this->guardFactory)($this->allowlist($state, $policy));
            [$desired, $refused] = $this->desired($state, $policy, $guard);
            $memo = $state['enforcer'];
            $hash = sha1(implode(',', $desired));
            $now = ($this->clock)();

            $fresh = ($memo['applied_hash'] ?? null) === $hash
                && $now - (int) ($memo['verified_at'] ?? 0) < $this->enforcer->verifyInterval();

            if ($fresh && !$force) {
                return ['ok' => true, 'skipped' => true, 'enforced' => count($desired), 'refused' => $refused];
            }

            if (!$force && ($memo['applied_hash'] ?? null) === $hash) {
                $live = $this->enforcer->inspect();

                if ($live['enforced'] === count($desired) && $live['active'] !== false) {
                    $this->saveMemo($memo + [], ['verified_at' => $now]);

                    return ['ok' => true, 'verified' => true, 'enforced' => count($desired), 'refused' => $refused];
                }
            }

            $result = $this->enforcer->apply($desired, $memo);

            $this->saveMemo($result['memo'], [
                'applied_hash' => $result['ok'] ? $hash : null,
                'verified_at' => $result['ok'] ? $now : 0,
                'applied_at' => $now,
                'enforced' => $result['enforced'],
                'wanted' => count($desired),
                'last_error' => $result['error'],
                'detail' => $result['detail'],
            ], $result['ok'] ? array_keys(array_flip($desired)) : []);

            if (!$result['ok']) {
                Log::warning('[IPS] Firewall did not converge', ['enforcer' => $this->enforcer->name(), 'error' => $result['error']]);
            }

            return [
                'ok' => $result['ok'],
                'enforced' => $result['enforced'],
                'wanted' => count($desired),
                'refused' => $refused,
                'error' => $result['error'],
            ];
        } finally {
            if ($lock !== false) {
                flock($lock, LOCK_UN);
                fclose($lock);
            }
        }
    }

    /**
     * @return array{0: array<int, string>, 1: array<string, string>} addresses to enforce, refused ip => reason
     */
    private function desired(array $state, IpsPolicy $policy, IpsSafetyGuard $guard): array
    {
        $want = [];
        $refused = [];

        foreach ($state['blocks'] as $ip => $block) {
            $source = (string) ($block['source'] ?? '');

            if (!$policy->enforcesSource($source)) {
                continue;
            }

            $why = $guard->refusal((string) $ip, allowPrivate: $source !== self::SOURCE_IPS);

            if ($why !== null) {
                $refused[(string) $ip] = $why;
                continue;
            }

            $want[] = (string) IpsSafetyGuard::normalize((string) $ip);
        }

        $want = array_values(array_unique($want));
        sort($want);

        return [$want, $refused];
    }

    /** @param array<int, string> $applied addresses now in the firewall */
    private function saveMemo(array $memo, array $changes, array $applied = []): void
    {
        $this->store->mutate(function (array &$state) use ($memo, $changes, $applied) {
            $state['enforcer'] = array_merge($memo, $changes, ['name' => $this->enforcer->name()]);

            if ($applied === [] || $this->ledger === null) {
                return;
            }

            $in = array_flip($applied);

            foreach ($state['blocks'] as $ip => &$block) {
                if (isset($in[$ip]) && ($block['ledger_state'] ?? null) === EdrActionLedger::STATE_PENDING && !empty($block['ledger_id'])) {
                    try {
                        $this->ledger->markApplied((string) $block['ledger_id'], ['ip' => $ip, 'enforcer' => $this->enforcer->name()]);
                        $block['ledger_state'] = EdrActionLedger::STATE_APPLIED;
                    } catch (\Throwable $e) {
                        Log::warning('[IPS] Ledger update failed: ' . $e->getMessage());
                    }
                }
            }
            unset($block);
        });
    }

    /* ------------------------------------------------------------------ */
    /* Operator and EDR actions                                            */
    /* ------------------------------------------------------------------ */

    /**
     * Block an address now.
     *
     * @param string|null $ledgerId pass the EDR action id when the caller has
     *        already recorded the action (EdrResponder does); otherwise the
     *        block is recorded here.
     */
    public function block(string $ip, int $ttl, string $reason, string $source = self::SOURCE_MANUAL, ?string $ledgerId = null): array
    {
        $n = IpsSafetyGuard::normalize($ip);

        if ($n === null) {
            return ['success' => false, 'error' => 'not_an_ip_address'];
        }

        if (!$this->enforcer->isSupported()) {
            return ['success' => false, 'error' => 'unsupported: ' . $this->enforcer->unsupportedReason()];
        }

        $now = ($this->clock)();
        $ttl = max(60, min(30 * 86400, $ttl));
        $policy = IpsPolicy::fromHubConfig($this->hubConfig());

        if (!$policy->enforcesSource($source)) {
            // Recorded as what it would have done, and reported as not done:
            // a responder told "success" would mark the action applied.
            $this->store->mutate(function (array &$state) use ($n, $source, $reason, $policy, $ttl) {
                IpsStateStore::remember($state, ['action' => 'would_block', 'stage' => $policy->stage(),
                    'ip' => $n, 'source' => $source, 'reason' => $reason, 'ttl' => $ttl]);
            });

            return ['success' => false, 'error' => 'ips_stage_' . $policy->stage(), 'ip' => $n];
        }

        $error = $this->store->mutate(function (array &$state) use ($n, $ttl, $reason, $source, $ledgerId, $now, $policy) {
            $why = ($this->guardFactory)($this->allowlist($state, $policy))->refusal($n, allowPrivate: true);

            if ($why !== null) {
                IpsStateStore::remember($state, ['action' => 'refused', 'ip' => $n, 'source' => $source, 'reason' => $why]);

                return $why;
            }

            $entry = [
                'ip' => $n,
                'source' => $source,
                'reason' => $reason !== '' ? $reason : 'Blocked by operator',
                'created_at' => $now,
                'expires_at' => $now + $ttl,
                'hits' => 0,
            ];

            $entry['ledger_id'] = $ledgerId ?? $this->recordInLedger($entry, $source === self::SOURCE_MANUAL ? 'console' : $source);

            // A ledger row passed in belongs to the responder, which marks it
            // itself; one recorded here is marked applied once the firewall
            // actually holds the address.
            $entry['ledger_state'] = $ledgerId !== null
                ? 'external'
                : ($entry['ledger_id'] !== null ? EdrActionLedger::STATE_PENDING : null);

            $state['blocks'][$n] = $entry;
            IpsStateStore::remember($state, ['action' => 'blocked'] + $entry);

            return null;
        });

        if ($error !== null) {
            return ['success' => false, 'error' => $error];
        }

        $firewall = $this->converge($policy, force: true);

        return [
            'success' => (bool) $firewall['ok'],
            'error' => $firewall['ok'] ? null : ($firewall['error'] ?? null),
            'ip' => $n,
            'expires_at' => $now + $ttl,
            'firewall' => $firewall,
        ];
    }

    public function unblock(string $ip, string $by = 'console'): array
    {
        $n = IpsSafetyGuard::normalize($ip);

        if ($n === null) {
            return ['success' => false, 'error' => 'not_an_ip_address'];
        }

        $found = $this->store->mutate(function (array &$state) use ($n, $by) {
            $block = $state['blocks'][$n] ?? null;

            if ($block === null) {
                return false;
            }

            unset($state['blocks'][$n], $state['hits'][$n]);
            $this->closeInLedger($block, EdrActionLedger::STATE_REVERTED);
            IpsStateStore::remember($state, ['action' => 'unblocked', 'ip' => $n, 'source' => $block['source'] ?? null,
                'reason' => 'by ' . $by]);

            return true;
        });

        $firewall = $this->converge(null, force: true);

        return ['success' => true, 'was_blocked' => $found, 'ip' => $n, 'firewall' => $firewall];
    }

    /** Never block this address (or CIDR) again, and lift any block on it. */
    public function allow(string $entry, string $note = ''): array
    {
        $entry = trim($entry);
        $probe = new IpsSafetyGuard([], [], [$entry]);
        $base = explode('/', $entry)[0];

        if ($probe->allowlisted($base) === null) {
            return ['success' => false, 'error' => 'not_an_ip_or_cidr'];
        }

        $lifted = $this->store->mutate(function (array &$state) use ($entry, $note, $probe) {
            $state['allow'][$entry] = ['note' => $note, 'added_at' => ($this->clock)()];
            $lifted = [];

            foreach ($state['blocks'] as $ip => $block) {
                if ($probe->allowlisted((string) $ip) !== null) {
                    unset($state['blocks'][$ip]);
                    $this->closeInLedger($block, EdrActionLedger::STATE_REVERTED);
                    $lifted[] = $ip;
                }
            }

            IpsStateStore::remember($state, ['action' => 'allowed', 'ip' => $entry, 'reason' => $note, 'lifted' => $lifted]);

            return $lifted;
        });

        return ['success' => true, 'entry' => $entry, 'lifted' => $lifted, 'firewall' => $this->converge(null, force: true)];
    }

    public function disallow(string $entry): array
    {
        $removed = $this->store->mutate(function (array &$state) use ($entry) {
            $had = isset($state['allow'][$entry]);
            unset($state['allow'][$entry]);

            return $had;
        });

        return ['success' => true, 'entry' => $entry, 'removed' => $removed];
    }

    /** Lift every block, or every block from one source. */
    public function flush(?string $source = null): array
    {
        $count = $this->store->mutate(function (array &$state) use ($source) {
            $n = 0;

            foreach ($state['blocks'] as $ip => $block) {
                if ($source === null || ($block['source'] ?? null) === $source) {
                    unset($state['blocks'][$ip]);
                    $this->closeInLedger($block, EdrActionLedger::STATE_REVERTED);
                    $n++;
                }
            }

            $state['hits'] = [];
            IpsStateStore::remember($state, ['action' => 'flushed', 'source' => $source, 'count' => $n]);

            return $n;
        });

        return ['success' => true, 'removed' => $count, 'firewall' => $this->converge(null, force: true)];
    }

    /* ------------------------------------------------------------------ */
    /* Status                                                              */
    /* ------------------------------------------------------------------ */

    /**
     * Everything a console needs, from the state file plus — when privileged —
     * a live read of the firewall.
     */
    public function status(array $config, bool $live = true): array
    {
        $policy = IpsPolicy::fromHubConfig($config);
        $state = $this->store->read();
        $policySource = 'hub_config';

        // The consoles run unprivileged, and on a host where the Hub config is
        // root-only they read it as empty — which would show "IPS off" on a
        // host that is enforcing. The enforcement loop runs as root and writes
        // the policy it applied into the state file; that is the truer answer.
        if ($config === [] && is_array($state['cycle']['policy'] ?? null)) {
            $seen = $state['cycle']['policy'];
            $policy = new IpsPolicy(['enabled' => (bool) ($seen['enabled'] ?? false), 'stage' => (string) ($seen['stage'] ?? '')]);
            $policySource = 'last_cycle';
        }
        $now = ($this->clock)();

        $bySource = [];
        $blocks = [];

        foreach ($state['blocks'] as $ip => $block) {
            $source = (string) ($block['source'] ?? 'unknown');
            $enforced = $policy->enforcesSource($source);
            $bySource[$source] = ($bySource[$source] ?? 0) + 1;
            $blocks[] = $block + [
                'ip' => $ip,
                'enforced' => $enforced,
                'remaining_seconds' => isset($block['expires_at']) ? max(0, (int) $block['expires_at'] - $now) : null,
            ];
        }

        usort($blocks, fn ($a, $b) => ($b['created_at'] ?? 0) <=> ($a['created_at'] ?? 0));

        $inspect = $live ? $this->enforcer->inspect() : ['active' => null, 'enforced' => null, 'detail' => []];
        $memo = $state['enforcer'];
        $supported = $this->enforcer->isSupported();

        $stateWord = match (true) {
            !$supported => 'unsupported',
            !empty($memo['last_error']) => 'degraded',
            $policy->stage() !== IpsPolicy::STAGE_ENFORCE => 'observing',
            !$policy->enabled() => 'disabled',
            default => 'ok',
        };

        return [
            'state' => $stateWord,
            'enforcer' => $this->enforcer->name(),
            'supported' => $supported,
            'unsupported_reason' => $this->enforcer->unsupportedReason(),
            'policy' => $policy->describe() + ['source' => $policySource],
            'firewall' => [
                'active' => $inspect['active'],
                'enforced_live' => $inspect['enforced'],
                'enforced_last_apply' => $memo['enforced'] ?? null,
                'wanted' => $memo['wanted'] ?? null,
                'applied_at' => isset($memo['applied_at']) ? date('c', (int) $memo['applied_at']) : null,
                'last_error' => $memo['last_error'] ?? null,
                'detail' => $inspect['detail'] + (is_array($memo['detail'] ?? null) ? $memo['detail'] : []),
            ],
            'counts' => [
                'blocks' => count($blocks),
                'by_source' => $bySource,
                'allowlist' => count($state['allow']),
                'watching' => count($state['hits']),
            ],
            'last_cycle' => $state['cycle'] === [] ? null : $state['cycle'] + ['at_iso' => date('c', (int) ($state['cycle']['at'] ?? 0))],
            'blocks' => $blocks,
            'allowlist' => $state['allow'],
            'recent' => array_slice($state['recent'], 0, 50),
            'action' => match ($stateWord) {
                'unsupported' => $this->enforcer->unsupportedReason(),
                'degraded' => (string) $memo['last_error'],
                'disabled' => '在 Hub 啟用 IPS（ips_enabled + suricata_mode=ips）後才會自動封鎖',
                'observing' => 'IPS 在 ' . $policy->stage() . ' 階段：自動、Hub、EDR 的封鎖只記錄不執行（手動封鎖仍生效）；在 Hub 設 ips_stage=enforce 才會實際封鎖',
                default => null,
            },
        ];
    }

    /* ------------------------------------------------------------------ */
    /* EDR links                                                           */
    /* ------------------------------------------------------------------ */

    /**
     * Name the process behind each new block. Best effort and after the fact:
     * the block is already in place, and an attribution failure must not
     * delay it.
     *
     * @param array<string, array> $events peer => eve event
     */
    private function attach(array $events): void
    {
        try {
            $peers = array_keys($events);
            $attributed = ($this->attributor)(array_values($events))['alerts'] ?? [];

            $this->store->mutate(function (array &$state) use ($peers, $attributed) {
                foreach ($peers as $i => $peer) {
                    $a = $attributed[$i]['edr_attribution'] ?? null;

                    if (!is_array($a) || !isset($state['blocks'][$peer])) {
                        continue;
                    }

                    $state['blocks'][$peer]['process'] = [
                        'confidence' => $a['confidence'] ?? 'none',
                        'reason' => $a['reason'] ?? null,
                        'processes' => array_slice((array) ($a['processes'] ?? []), 0, 3),
                    ];

                    foreach ($state['recent'] as &$entry) {
                        if (($entry['ip'] ?? null) === $peer && ($entry['action'] ?? null) === 'blocked' && !isset($entry['process']['confidence'])) {
                            $entry['process'] = $state['blocks'][$peer]['process'];
                            break;
                        }
                    }
                    unset($entry);
                }
            });
        } catch (\Throwable $e) {
            Log::info('[IPS] Attribution skipped: ' . $e->getMessage());
        }
    }

    private function recordInLedger(array $entry, string $requestedBy): ?string
    {
        if ($this->ledger === null) {
            return null;
        }

        $id = 'ips-' . substr(sha1($entry['ip'] . '|' . $entry['created_at'] . '|' . $entry['source']), 0, 20);

        try {
            $ok = $this->ledger->record(
                $id,
                'block_ip',
                ['ip' => $entry['ip'], 'sid' => $entry['sid'] ?? null, 'direction' => $entry['direction'] ?? null],
                (string) ($entry['reason'] ?? ''),
                $requestedBy,
                true,
                $entry['expires_at'] ?? null
            );

            return $ok ? $id : null;
        } catch (\Throwable $e) {
            Log::warning('[IPS] Ledger record failed: ' . $e->getMessage());

            return null;
        }
    }

    private function closeInLedger(array $block, string $state): void
    {
        if ($this->ledger === null || empty($block['ledger_id'])) {
            return;
        }

        try {
            $this->ledger->markReverted((string) $block['ledger_id'], $state, ['ip' => $block['ip'] ?? null]);
        } catch (\Throwable $e) {
            Log::warning('[IPS] Ledger revert failed: ' . $e->getMessage());
        }
    }

    /* ------------------------------------------------------------------ */
    /* Helpers                                                             */
    /* ------------------------------------------------------------------ */

    /** Hub allowlist plus the console's. */
    private function allowlist(array $state, IpsPolicy $policy): array
    {
        return array_merge($policy->allowlist(), array_keys($state['allow']));
    }

    private function eventTime(array $event): ?int
    {
        $ts = $event['timestamp'] ?? null;

        if (!is_string($ts) || $ts === '') {
            return null;
        }

        $t = strtotime($ts);

        return $t === false ? null : $t;
    }

    private function hubConfig(): array
    {
        if ($this->configLoader !== null) {
            return ($this->configLoader)();
        }

        $raw = @file_get_contents(storage_path('app/waf_config.json'));
        $decoded = is_string($raw) ? json_decode($raw, true) : null;

        return is_array($decoded) ? $decoded : [];
    }
}
