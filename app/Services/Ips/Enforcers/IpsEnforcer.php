<?php

namespace App\Services\Ips\Enforcers;

/**
 * Makes the host firewall drop traffic to and from exactly a given set of
 * addresses.
 *
 * Converge, never append: apply() is handed the whole desired set every time
 * and makes the kernel match it. An enforcer that only adds and removes
 * entries drifts the moment one call fails, and the drift is invisible — the
 * old pf enforcer flushed and re-added its table every fifteen seconds partly
 * to paper over exactly that, leaving a gap with nothing blocked each time.
 */
interface IpsEnforcer
{
    /** Short machine name: pf, windows-firewall, suricata-inline. */
    public function name(): string;

    public function isSupported(): bool;

    /** Whether the firewall can be driven from here at all, with a reason when not. */
    public function unsupportedReason(): ?string;

    /**
     * @param array<int, string> $addresses normalized IPs, already guarded
     * @param array $memo what this enforcer remembered from the last apply
     * @return array{ok:bool, enforced:int, error:?string, memo:array, detail:array}
     */
    public function apply(array $addresses, array $memo): array;

    /**
     * What the firewall actually holds right now, read back from it.
     *
     * @return array{active:?bool, enforced:?int, detail:array}
     */
    public function inspect(): array;

    /** Seconds an unchanged set may go without being read back. */
    public function verifyInterval(): int;
}
