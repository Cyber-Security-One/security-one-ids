<?php

namespace App\Services\Ips\Enforcers;

use App\Services\Ips\CommandRunner;
use App\Services\Ips\IpsSafetyGuard;

/**
 * Windows: drops traffic through Windows Defender Firewall rules in one group.
 *
 * Rules rather than a WFP callout or WinDivert: the firewall is on every
 * supported Windows, survives reboots without the agent, shows up in the
 * console an administrator already knows, and needs no driver signing. The
 * IPS's own inline path on Windows was the Cygwin Suricata build, which
 * crashes past roughly 500 rules; this does not depend on it.
 *
 * Addresses are split across numbered rule pairs (inbound and outbound) of at
 * most CHUNK addresses each, because one rule's RemoteAddress list has a
 * practical ceiling and an oversized one fails as a whole.
 *
 * Two things this must never do. It must never leave a block rule whose
 * RemoteAddress is empty, because the firewall reads an empty list as "Any"
 * and that rule then blocks the entire network. And it must never put an
 * unvalidated string inside the script it generates. Every address is
 * re-validated here even though the controller already did it, because this
 * is the line that becomes code.
 */
final class WindowsFirewallEnforcer implements IpsEnforcer
{
    public const GROUP = 'SecurityOne IPS';
    public const CHUNK = 400;

    public function __construct(
        private CommandRunner $runner,
        private ?bool $supported = null,
        private ?string $scratchDir = null,
    ) {
    }

    public function name(): string
    {
        return 'windows-firewall';
    }

    public function isSupported(): bool
    {
        return $this->supported ?? PHP_OS_FAMILY === 'Windows';
    }

    public function unsupportedReason(): ?string
    {
        return $this->isSupported() ? null : '只支援 Windows';
    }

    /**
     * The PowerShell that makes the group hold exactly these addresses.
     *
     * Existing rules are updated in place rather than deleted and recreated,
     * so a converge never opens a window with nothing blocked.
     *
     * @param array<int, string> $addresses
     */
    public static function script(array $addresses): string
    {
        $clean = [];

        foreach ($addresses as $address) {
            $n = is_string($address) ? IpsSafetyGuard::normalize($address) : null;

            if ($n !== null) {
                $clean[$n] = true;
            }
        }

        $lines = [
            '$ErrorActionPreference = "Stop"',
            '$group = \'' . self::GROUP . '\'',
            '$chunks = @()',
        ];

        foreach (array_chunk(array_keys($clean), self::CHUNK) as $chunk) {
            // Every element has passed inet_pton/inet_ntop, so it is hex,
            // digits, dots and colons — nothing that can end a quoted string.
            $lines[] = '$chunks += ,@(' . implode(',', array_map(fn ($ip) => "'{$ip}'", $chunk)) . ')';
        }

        $lines[] = <<<'PS'
$want = @{}
for ($i = 0; $i -lt $chunks.Count; $i++) {
    $addrs = [string[]]$chunks[$i]
    if ($addrs.Count -eq 0) { continue }
    foreach ($dir in 'Inbound', 'Outbound') {
        $name = "SecurityOne-IPS-$dir-$i"
        $want[$name] = $true
        $rule = Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue
        if ($rule) {
            Set-NetFirewallRule -Name $name -RemoteAddress $addrs -Action Block -Enabled True
        } else {
            New-NetFirewallRule -Name $name -DisplayName "SecurityOne IPS $dir $i" -Group $group `
                -Direction $dir -Action Block -RemoteAddress $addrs -Profile Any -Enabled True | Out-Null
        }
    }
}
Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue |
    Where-Object { -not $want.ContainsKey($_.Name) } |
    Remove-NetFirewallRule
PS;

        return implode("\r\n", $lines) . "\r\n" . self::inspectScript();
    }

    /** Reads the group back as JSON: what the firewall holds, not what we sent. */
    public static function inspectScript(): string
    {
        return <<<'PS'
$rules = @(Get-NetFirewallRule -Group 'SecurityOne IPS' -ErrorAction SilentlyContinue)
$in = @{}; $empty = 0
foreach ($r in $rules) {
    $f = $r | Get-NetFirewallAddressFilter
    $list = @($f.RemoteAddress)
    if ($list.Count -eq 0 -or $list -contains 'Any') { $empty++ }
    if ($r.Direction -eq 'Inbound') { foreach ($a in $list) { $in[$a] = $true } }
}
$profiles = @(Get-NetFirewallProfile | Where-Object { $_.Enabled -eq 'True' -or $_.Enabled -eq $true }).Count
[pscustomobject]@{ rules = $rules.Count; addresses = $in.Count; any_rules = $empty; profiles_enabled = $profiles } | ConvertTo-Json -Compress
PS;
    }

    public function apply(array $addresses, array $memo): array
    {
        if (!$this->isSupported()) {
            return ['ok' => false, 'enforced' => 0, 'error' => 'unsupported', 'memo' => $memo, 'detail' => []];
        }

        $run = $this->powershell(self::script($addresses));
        $state = $this->parse($run['out']);

        if ($run['exit'] !== 0 || $state === null) {
            return [
                'ok' => false,
                'enforced' => (int) ($state['addresses'] ?? 0),
                'error' => 'powershell_failed: ' . trim(strtok(($run['err'] ?: $run['out']) . "\n", "\n")),
                'memo' => $memo,
                'detail' => $state ?? [],
            ];
        }

        $error = null;

        if (($state['any_rules'] ?? 0) > 0) {
            // A block rule matching Any is a host cut off from the network.
            // Tear the group down rather than leave it.
            $this->powershell("Get-NetFirewallRule -Group '" . self::GROUP . "' -ErrorAction SilentlyContinue | Remove-NetFirewallRule");
            $error = 'any_address_rule_removed';
        } elseif ((int) $state['addresses'] !== count(array_unique($addresses))) {
            $error = 'address_count_mismatch: want ' . count(array_unique($addresses)) . ', firewall holds ' . $state['addresses'];
        } elseif ($addresses !== [] && (int) ($state['profiles_enabled'] ?? 0) === 0) {
            $error = 'firewall_profiles_disabled: Windows 防火牆所有設定檔都已停用，規則不會生效';
        }

        return [
            'ok' => $error === null,
            'enforced' => (int) $state['addresses'],
            'error' => $error,
            'memo' => $memo,
            'detail' => $state,
        ];
    }

    public function inspect(): array
    {
        if (!$this->isSupported()) {
            return ['active' => null, 'enforced' => null, 'detail' => []];
        }

        $state = $this->parse($this->powershell(self::inspectScript())['out']);

        if ($state === null) {
            return ['active' => null, 'enforced' => null, 'detail' => []];
        }

        return [
            'active' => (int) ($state['profiles_enabled'] ?? 0) > 0,
            'enforced' => (int) ($state['addresses'] ?? 0),
            'detail' => $state,
        ];
    }

    public function verifyInterval(): int
    {
        // PowerShell costs about a second to start; reading the group back
        // every fifteen seconds would be most of the loop's time.
        return 300;
    }

    private function powershell(string $script): array
    {
        // A file rather than -Command: two thousand addresses overflow the
        // 32K command-line limit, and -EncodedCommand doubles the size.
        $dir = $this->scratchDir ?? storage_path('app/ips');

        if (!is_dir($dir)) {
            @mkdir($dir, 0755, true);
        }

        $file = $dir . DIRECTORY_SEPARATOR . 'apply-' . getmypid() . '-' . bin2hex(random_bytes(4)) . '.ps1';
        // UTF-8 with BOM, or Windows PowerShell 5.1 reads it as ANSI.
        file_put_contents($file, "\xEF\xBB\xBF" . $script);

        try {
            return $this->runner->run([
                'powershell.exe', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $file,
            ], 120);
        } finally {
            @unlink($file);
        }
    }

    private function parse(string $out): ?array
    {
        foreach (array_reverse(explode("\n", trim($out))) as $line) {
            $decoded = json_decode(trim($line), true);

            if (is_array($decoded) && array_key_exists('addresses', $decoded)) {
                return $decoded;
            }
        }

        return null;
    }
}
