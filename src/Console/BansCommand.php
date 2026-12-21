<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Console;

use Illuminate\Console\Command;
use Loogaroo\Parry\Admin\Support\Format;
use Loogaroo\Parry\Ip\BanManager;
use Loogaroo\Parry\Ip\IpState;

/**
 * Lists the active bans and temporary allowances.
 */
final class BansCommand extends Command
{
    protected $signature = 'parry:bans';

    protected $description = 'Lists the active bans and temporary allowances.';

    public function handle(BanManager $bans): int
    {
        $states = $bans->active();

        if ($states === []) {
            $this->components->info('No active ban or temporary allowance.');

            return self::SUCCESS;
        }

        $this->table(['IP', 'Type', 'Origin', 'Reason', 'Offenses', 'Since', 'Expires in'], array_map(static fn (IpState $s): array => [
            $s->ip,
            $s->isBan() ? 'ban' : 'autorisation',
            $s->by,
            $s->reason,
            (string) $s->offenses,
            Format::since($s->at),
            Format::duration($s->remainingSeconds()),
        ], $states));

        return self::SUCCESS;
    }
}
