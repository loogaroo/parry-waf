<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Console;

use Illuminate\Console\Command;
use Loogaroo\Parry\Stats\Statistics;

/**
 * Clears statistics and recent incidents (bans are kept).
 */
final class ClearStatsCommand extends Command
{
    protected $signature = 'parry:clear-stats {--force : Do not ask for confirmation}';

    protected $description = 'Clears Parry statistics and recent incidents (bans are kept).';

    public function handle(Statistics $statistics): int
    {
        if (! $this->option('force') && ! $this->confirm('Clear all statistics and recent incidents?')) {
            $this->components->info('Nothing was cleared.');

            return self::SUCCESS;
        }

        $statistics->clear();
        $this->components->info('Statistics and recent incidents cleared.');

        return self::SUCCESS;
    }
}
