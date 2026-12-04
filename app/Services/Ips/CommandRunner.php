<?php

namespace App\Services\Ips;

/**
 * Runs an external program. The one seam between the IPS and the kernel.
 *
 * Commands are argv arrays, never shell strings: the enforcers hand addresses
 * that arrived in eve.json and the Hub config to pfctl and PowerShell, and a
 * shell in between is one quoting mistake away from running them.
 */
interface CommandRunner
{
    /**
     * @param array<int, string> $argv
     * @return array{exit:int, out:string, err:string}
     */
    public function run(array $argv, int $timeoutSeconds = 15, ?string $stdin = null): array;
}
