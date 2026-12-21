<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Console;

use Illuminate\Console\Command;
use InvalidArgumentException;
use Loogaroo\Parry\Ip\BanManager;
use Loogaroo\Parry\Logging\WafLogger;

/**
 * Lifts the ban (or temporary allowance) of an IP address.
 */
final class UnbanCommand extends Command
{
    protected $signature = 'parry:unban {ip : IPv4 or IPv6 address}';

    protected $description = 'Lifts the ban of an IP address.';

    public function handle(BanManager $bans, WafLogger $logger): int
    {
        $ip = $bans->subjectFor((string) $this->argument('ip'));

        if ($ip === null) {
            $this->components->error('Invalid IP address.');

            return self::FAILURE;
        }

        try {
            $existed = $bans->unban($ip);
        } catch (InvalidArgumentException) {
            $this->components->error('Invalid IP address.');

            return self::FAILURE;
        }

        if (! $existed) {
            $this->components->warn($ip.' was not banned.');

            return self::SUCCESS;
        }

        $logger->banChange('unbanned', $ip, 'console');
        $this->components->info($ip.' unbanned.');

        return self::SUCCESS;
    }
}
