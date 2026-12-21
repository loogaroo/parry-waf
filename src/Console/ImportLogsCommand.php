<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Console;

use Illuminate\Console\Command;
use Illuminate\Support\Carbon;
use Loogaroo\Parry\Admin\Support\Format;
use Loogaroo\Parry\Admin\Support\LogReader;
use Loogaroo\Parry\Settings;
use Loogaroo\Parry\Stats\LogImporter;

/**
 * Rebuilds statistics, recent incidents and active bans from the Parry
 * log files, after the cache was flushed (deployment, Redis restart…).
 */
final class ImportLogsCommand extends Command
{
    protected $signature = 'parry:import-logs
        {files?* : Log files to import (default: the files of the Parry log channel)}
        {--days= : Only import the last N days (default: the statistics retention)}
        {--no-bans : Do not restore active bans}
        {--force : Do not ask for confirmation}';

    protected $description = 'Rebuilds Parry statistics, recent incidents and active bans from the log files.';

    public function handle(LogImporter $importer, Settings $settings): int
    {
        /** @var list<string> $files */
        $files = array_values(array_filter((array) $this->argument('files'), 'is_string'));

        if ($files === []) {
            $path = config('logging.channels.'.$settings->logChannel.'.path');
            if (! \is_string($path) || $path === '') {
                $this->components->error('The "'.$settings->logChannel.'" log channel does not write to a file: pass the files to import.');

                return self::FAILURE;
            }

            $directory = \dirname($path);
            $files = array_map(static fn (array $file): string => $directory.'/'.$file['name'], (new LogReader($path))->files());
            sort($files);
        }

        $missing = array_filter($files, static fn (string $file): bool => ! is_file($file) || ! is_readable($file));
        if ($missing !== []) {
            $this->components->error('Unreadable file(s): '.implode(', ', $missing));

            return self::FAILURE;
        }

        if ($files === []) {
            $this->components->warn('No log file found.');

            return self::SUCCESS;
        }

        $days = $this->option('days');
        $since = is_numeric($days) && (int) $days > 0 ? Carbon::now()->startOfDay()->subDays((int) $days - 1) : null;

        $this->components->twoColumnDetail('Files', (string) \count($files));
        if (! $this->option('force') && ! $this->confirm('Current statistics and recent incidents will be replaced by those rebuilt from the logs. Continue?', true)) {
            $this->components->info('Nothing was imported.');

            return self::SUCCESS;
        }

        $report = $importer->import($files, ! $this->option('no-bans'), $since);

        $this->components->twoColumnDetail('Lines read', Format::number($report['lines']));
        $this->components->twoColumnDetail('Events imported', Format::number($report['events']));
        $this->components->twoColumnDetail('Skipped (outside retention or unknown)', Format::number($report['skipped']));
        $this->components->twoColumnDetail('Invalid lines', Format::number($report['invalid']));
        $this->components->twoColumnDetail('Recent incidents', Format::number($report['recent']));
        $this->components->twoColumnDetail('Bans restored', $this->option('no-bans') ? 'skipped' : Format::number($report['bans']));
        $this->components->info('Statistics rebuilt from the logs. The analyzed request counter cannot be rebuilt: it starts again from zero.');

        return self::SUCCESS;
    }
}
