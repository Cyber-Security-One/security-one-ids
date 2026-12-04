<?php

namespace App\Services\Ips\Enforcers;

/**
 * Linux: Suricata sits inline on NFQUEUE and drops the packet itself, so there
 * is no host-firewall table for this layer to drive. Present so the status and
 * the consoles have a truthful answer rather than a missing one.
 */
final class SuricataInlineEnforcer implements IpsEnforcer
{
    public function name(): string
    {
        return 'suricata-inline';
    }

    public function isSupported(): bool
    {
        return false;
    }

    public function unsupportedReason(): ?string
    {
        return 'Linux 由 Suricata NFQUEUE inline 直接丟包，不經過主機防火牆封鎖表';
    }

    public function apply(array $addresses, array $memo): array
    {
        return ['ok' => false, 'enforced' => 0, 'error' => 'unsupported', 'memo' => $memo, 'detail' => []];
    }

    public function inspect(): array
    {
        return ['active' => null, 'enforced' => null, 'detail' => []];
    }

    public function verifyInterval(): int
    {
        return 3600;
    }
}
