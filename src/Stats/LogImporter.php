<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Stats;

use Carbon\CarbonInterface;
use Illuminate\Support\Carbon;
use Loogaroo\Parry\Ip\BanManager;
use Loogaroo\Parry\Ip\IpState;
use Loogaroo\Parry\Settings;
use Throwable;

/**
 * Rebuilds the state kept in the cache from the Parry JSON log files, for
 * instance after the cache was flushed by a deployment or a Redis restart:
 *
 *  - statistics (counters, categories, tops) in their original time
 *    buckets, within the configured retention;
 *  - recent incidents (the last "recent_size" events);
 *  - bans still active, and the repeat-offense memory.
 *
 * What the logs do not contain cannot be rebuilt: the sampled request
 * counter, requests from banned IPs when "banned_requests" is off, and
 * temporary allowances.
 *
 * Lines are streamed (files of any size); nothing in them is executed or
 * unserialized, they are only JSON-decoded.
 */
final class LogImporter
{
    /** Longest line considered (longer lines are skipped). */
    private const MAX_LINE = 1_048_576;

    /** @var array<string, array{granularity: Granularity, bucket: string, counters: array<string, int>, tops: array<string, array<string, int>>}> */
    private array $buckets = [];

    /** @var list<array{0: int, 1: array<string, mixed>}> */
    private array $recent = [];

    /** @var array<string, array{0: int, 1: ?IpState}> Subject => (time of the last ban/unban, ban or null). */
    private array $bans = [];

    /** @var array<string, array{0: int, 1: int}> Subject => (offenses, time of the last automatic ban). */
    private array $offenses = [];

    /** @var array{files: int, lines: int, events: int, skipped: int, invalid: int} */
    private array $report = ['files' => 0, 'lines' => 0, 'events' => 0, 'skipped' => 0, 'invalid' => 0];

    public function __construct(
        private readonly Statistics $statistics,
        private readonly BanManager $banManager,
        private readonly Settings $settings,
    ) {}

    /**
     * Imports the given files. Statistics and recent incidents are replaced
     * (the import is idempotent); bans are only added when the IP has no
     * current state.
     *
     * @param  list<string>  $files
     * @return array{files: int, lines: int, events: int, skipped: int, invalid: int, buckets: int, recent: int, bans: int}
     */
    public function import(array $files, bool $restoreBans = true, ?CarbonInterface $since = null): array
    {
        $this->buckets = $this->recent = $this->bans = $this->offenses = [];
        $this->report = ['files' => 0, 'lines' => 0, 'events' => 0, 'skipped' => 0, 'invalid' => 0];

        $now = Carbon::now();
        $oldest = Granularity::Day->sub(Granularity::Day->start($now), $this->settings->statsRetention['day']);
        if ($since !== null && $since->greaterThan($oldest)) {
            $oldest = $since;
        }

        foreach ($files as $file) {
            $this->readFile($file, $oldest->getTimestamp(), $now);
        }

        $this->statistics->clear();
        $repository = $this->statistics->repository();

        foreach ($this->buckets as $entry) {
            $repository->add($entry['granularity'], $entry['bucket'], $entry['counters'], $entry['tops']);
        }

        foreach ($this->latestRecent() as $event) {
            $repository->pushRecent($event);
        }

        $restored = 0;
        if ($restoreBans) {
            foreach ($this->offenses as $subject => [$count, $at]) {
                $this->banManager->restoreOffenses($subject, $count, $at);
            }
            foreach ($this->bans as [, $state]) {
                if ($state !== null && $this->banManager->restore($state)) {
                    $restored++;
                }
            }
        }

        return $this->report + ['buckets' => \count($this->buckets), 'recent' => min(\count($this->recent), $this->settings->recentSize), 'bans' => $restored];
    }

    private function readFile(string $file, int $oldest, CarbonInterface $now): void
    {
        $handle = is_file($file) && is_readable($file) ? @fopen($file, 'rb') : false;
        if ($handle === false) {
            return;
        }

        $this->report['files']++;

        try {
            while (($line = fgets($handle, self::MAX_LINE)) !== false) {
                $this->report['lines']++;
                $line = trim($line);
                if ($line === '') {
                    continue;
                }

                $event = json_decode($line, true, 32);
                $time = \is_array($event) && \is_string($event['timestamp'] ?? null) ? $this->parseTime($event['timestamp']) : null;

                if (! \is_array($event) || $time === null || ! \is_string($event['action'] ?? null)) {
                    $this->report['invalid']++;

                    continue;
                }

                if ($time->getTimestamp() < $oldest || $time->greaterThan($now)) {
                    $this->report['skipped']++;

                    continue;
                }

                /** @var array<string, mixed> $event */
                $this->replay($event, $time, $now);
            }
        } finally {
            fclose($handle);
        }
    }

    /**
     * @param  array<string, mixed>  $event
     */
    private function replay(array $event, CarbonInterface $time, CarbonInterface $now): void
    {
        $action = (string) $event['action'];
        $reason = \is_string($event['reason'] ?? null) ? $event['reason'] : null;
        $ip = \is_string($event['ip'] ?? null) ? $event['ip'] : '';
        $path = \is_string($event['path'] ?? null) ? mb_substr($event['path'], 0, 200) : '';
        $rules = self::strings($event['rules'] ?? []);

        $counters = [];
        $tops = [];

        switch ($action) {
            case 'detected':
            case 'blocked':
                if ($action === 'blocked' && \in_array($reason, ['banned', 'blocklist'], true)) {
                    $counters = ['banned_hits' => 1, 'blocked' => 1];
                    break;
                }
                if ($rules === []) {
                    // Behavioral abuse alert (brute force, scanning): recent incidents only.
                    break;
                }
                $counters['detected'] = 1;
                if ($action === 'blocked') {
                    $counters['blocked'] = 1;
                }
                foreach (self::strings($event['categories'] ?? []) as $category) {
                    $counters['cat:'.$category] = 1;
                }
                $tops = ['ip' => [$ip], 'rule' => $rules, 'path' => [$path]];
                break;

            case 'rate_limited':
                $counters['rate_limited'] = 1;
                $tops = ['ip' => [$ip], 'path' => [$path]];
                break;

            case 'banned':
                $counters['banned'] = 1;
                $this->rememberBan($event, $ip, $time);
                break;

            case 'unbanned':
                if (($subject = $this->banManager->subjectFor($ip)) !== null) {
                    $this->setBan($subject, $time->getTimestamp(), null);
                }
                break;

            case 'error':
                $counters['errors'] = 1;
                break;

            default:
                $this->report['skipped']++;

                return;
        }

        $this->report['events']++;

        if ($counters !== []) {
            $this->aggregate($counters, $tops, $time, $now);
        }

        // Same events as the live buffer: incidents and abuse, not manual
        // ban changes nor internal errors outside a request.
        if ($action !== 'unbanned' && ! isset($event['by']) && ($action !== 'error' || $reason !== null)) {
            $this->recent[] = [$time->getTimestamp(), $event];
            if (\count($this->recent) > 2 * $this->settings->recentSize) {
                $this->recent = $this->latest($this->recent);
            }
        }
    }

    /**
     * @param  array<string, int>  $counters
     * @param  array<string, list<string>>  $tops
     */
    private function aggregate(array $counters, array $tops, CarbonInterface $time, CarbonInterface $now): void
    {
        foreach (Granularity::cases() as $granularity) {
            $retention = match ($granularity) {
                Granularity::Minute => $this->settings->statsRetention['minute'],
                Granularity::Hour => $this->settings->statsRetention['hour'],
                Granularity::Day => $this->settings->statsRetention['day'],
            };

            // Bucket outside the retention of this granularity: never read.
            if ($granularity->start($time)->lessThan($granularity->sub($granularity->start($now), $retention))) {
                continue;
            }

            $bucket = $granularity->bucket($time);
            $key = $granularity->value.':'.$bucket;
            $entry = $this->buckets[$key] ?? ['granularity' => $granularity, 'bucket' => $bucket, 'counters' => [], 'tops' => []];

            foreach ($counters as $metric => $amount) {
                $entry['counters'][$metric] = ($entry['counters'][$metric] ?? 0) + $amount;
            }

            if ($granularity !== Granularity::Minute) {
                foreach ($tops as $dimension => $items) {
                    foreach ($items as $item) {
                        if ($item !== '') {
                            $entry['tops'][$dimension][$item] = ($entry['tops'][$dimension][$item] ?? 0) + 1;
                        }
                    }
                }
            }

            $this->buckets[$key] = $entry;
        }
    }

    /**
     * @param  array<string, mixed>  $event
     */
    private function rememberBan(array $event, string $ip, CarbonInterface $time): void
    {
        $ban = $event['ban'] ?? null;
        $subject = $this->banManager->subjectFor($ip);
        if (! \is_array($ban) || $subject === null || ! \is_string($ban['until'] ?? null)) {
            return;
        }

        $until = $this->parseTime($ban['until']);
        if ($until === null) {
            return;
        }

        $by = \is_string($ban['by'] ?? null) ? $ban['by'] : 'manual';
        $offenses = is_numeric($ban['offenses'] ?? null) ? max(0, (int) $ban['offenses']) : 0;
        $reason = \is_string($ban['reason'] ?? null) ? $ban['reason'] : '';

        $this->setBan($subject, $time->getTimestamp(), new IpState($subject, IpState::BAN, $until->getTimestamp(), $reason, $by, $time->getTimestamp(), $offenses));

        if ($by === 'auto') {
            [$known, $last] = $this->offenses[$subject] ?? [0, 0];
            $this->offenses[$subject] = [max($known, $offenses + 1), max($last, $time->getTimestamp())];
        }
    }

    /**
     * Keeps the most recent ban change of a subject (files may come in any order).
     */
    private function setBan(string $subject, int $at, ?IpState $state): void
    {
        if (! isset($this->bans[$subject]) || $this->bans[$subject][0] <= $at) {
            $this->bans[$subject] = [$at, $state];
        }
    }

    /**
     * The last "recent_size" events, oldest first (pushed in that order).
     *
     * @return list<array<string, mixed>>
     */
    private function latestRecent(): array
    {
        return array_column($this->latest($this->recent), 1);
    }

    /**
     * The last "recent_size" events, oldest first; events of the same
     * second keep their order in the files (stable sort).
     *
     * @param  list<array{0: int, 1: array<string, mixed>}>  $events
     * @return list<array{0: int, 1: array<string, mixed>}>
     */
    private function latest(array $events): array
    {
        usort($events, static fn (array $a, array $b): int => $a[0] <=> $b[0]);

        return \array_slice($events, -$this->settings->recentSize);
    }

    private function parseTime(string $value): ?CarbonInterface
    {
        try {
            return Carbon::parse($value)->setTimezone(Carbon::now()->getTimezone());
        } catch (Throwable) {
            return null;
        }
    }

    /**
     * @return list<string>
     */
    private static function strings(mixed $value): array
    {
        return \is_array($value) ? array_values(array_filter($value, static fn (mixed $v): bool => \is_string($v) && $v !== '')) : [];
    }
}
