<?php

namespace App\Console\Commands;

use Illuminate\Console\Command;

/**
 * Kept so watchdogs already installed on hosts keep working until they update:
 * it runs one cycle of the IPS control layer, which replaced this command.
 *
 * What it replaced blocked nothing. It waited for `event_type: drop`, which a
 * passive Suricata never emits, and it filled a pf table that no loaded rule
 * referenced in an anchor the ruleset never evaluated. See
 * App\Services\Ips\Enforcers\PfEnforcer.
 */
class EnforcePfBlocks extends Command
{
    protected $signature = 'ids:pf-enforce
        {--eve= : eve.json path}
        {--limit=2000 : Ignored; kept for old watchdogs}
        {--ttl=3600 : Ignored; the TTL comes from the Hub (addons.ips_block_ttl)}';

    protected $description = 'Deprecated alias for ids:ips enforce';

    public function handle(): int
    {
        $args = ['action' => 'enforce'];

        if ($this->option('eve')) {
            $args['--eve'] = $this->option('eve');
        }

        return $this->call('ids:ips', $args);
    }
}
