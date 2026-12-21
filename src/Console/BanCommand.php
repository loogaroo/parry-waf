<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Console;

use Illuminate\Console\Command;
use InvalidArgumentException;
use Loogaroo\Parry\Admin\Support\Format;
use Loogaroo\Parry\Ip\BanManager;
use Loogaroo\Parry\Logging\WafLogger;
use Loogaroo\Parry\Stats\Statistics;

/**
 * Bans an IP address.
 */
final class BanCommand extends Command
{
    protected $signature = 'parry:ban {ip : IPv4 or IPv6 address} {--minutes= : Duration (default: parry.ip.auto_ban.ban_minutes)} {--reason= : Reason}';

    protected $description = 'Bans an IP address.';

    public function handle(BanManager $bans, WafLogger $logger, Statistics $statistics): int
    {
        $minutes = $this->option('minutes');

        try {
            $state = $bans->ban((string) $this->argument('ip'), is_numeric($minutes) ? max(1, (int) $minutes) : null, (string) $this->option('reason'), 'console');
        } catch (InvalidArgumentException) {
            $this->components->error('Invalid IP address. CIDR ranges belong in the blocklist (config/parry.php).');

            return self::FAILURE;
        }

        $logger->banChange('banned', $state, 'console');
        $statistics->recordBan();

        $this->components->info($state->ip.' is banned for '.Format::duration($state->remainingSeconds()).'.');

        return self::SUCCESS;
    }
}
