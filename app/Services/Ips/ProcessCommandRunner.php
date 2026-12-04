<?php

namespace App\Services\Ips;

use Illuminate\Support\Facades\Process;

final class ProcessCommandRunner implements CommandRunner
{
    public function run(array $argv, int $timeoutSeconds = 15, ?string $stdin = null): array
    {
        try {
            $pending = Process::timeout(max(1, $timeoutSeconds));

            if ($stdin !== null) {
                $pending = $pending->input($stdin);
            }

            $result = $pending->run($argv);

            return [
                'exit' => (int) $result->exitCode(),
                'out' => (string) $result->output(),
                'err' => (string) $result->errorOutput(),
            ];
        } catch (\Throwable $e) {
            // A missing binary or a timeout is an answer, not a crash: the
            // enforcer reports it and the next cycle tries again.
            return ['exit' => 127, 'out' => '', 'err' => $e->getMessage()];
        }
    }
}
