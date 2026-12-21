<?php

declare(strict_types=1);

use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Route;
use Loogaroo\Parry\Http\Middleware\ParryMiddleware;
use Loogaroo\Parry\Ip\BanManager;
use Loogaroo\Parry\Stats\LogImporter;
use Loogaroo\Parry\Stats\Period;
use Loogaroo\Parry\Stats\Statistics;

dataset('stores', ['array', 'file', 'database', 'redis']);

beforeEach(function (): void {
    $this->logDir = sys_get_temp_dir().'/parry-import-'.bin2hex(random_bytes(4));
    mkdir($this->logDir);
    config()->set('logging.channels.parry.path', $this->logDir.'/parry.log');
    app('log')->forgetChannel('parry');
});

afterEach(function (): void {
    Carbon::setTestNow();
    foreach (glob($this->logDir.'/*') ?: [] as $file) {
        unlink($file);
    }
    @rmdir($this->logDir);
});

/**
 * Writes JSON log lines to a daily file of the test log directory.
 *
 * @param  list<array<string, mixed>|string>  $events
 */
function writeLog(string $dir, string $date, array $events): string
{
    $file = $dir."/parry-{$date}.log";
    file_put_contents($file, implode('', array_map(static fn (array|string $e): string => (is_string($e) ? $e : json_encode($e))."\n", $events)), FILE_APPEND);

    return $file;
}

/**
 * @param  array<string, mixed>  $extra
 * @return array<string, mixed>
 */
function logEvent(string $action, string $time, array $extra = []): array
{
    return ['timestamp' => Carbon::parse($time)->format('Y-m-d\TH:i:s.vP'), 'incident_id' => '01J'.bin2hex(random_bytes(6)), 'action' => $action, 'mode' => 'block'] + $extra;
}

it('rebuilds the statistics after the cache was flushed, identical to the live ones', function (string $store): void {
    $this->useCacheStore($store);
    $this->parry(['mode' => 'block', 'stats.sample_rate' => 0.0, 'ip.auto_ban.threshold' => 3, 'logging.banned_requests' => true]);
    Route::middleware(ParryMiddleware::class)->get('/page', fn () => 'ok');

    $this->get('/page?q='.urlencode('1 union select password from users'))->assertForbidden();
    $this->get('/page?q='.urlencode('<script>alert(1)</script>'))->assertForbidden();
    $this->get('/page?q='.urlencode('../../etc/passwd'))->assertForbidden();
    $this->get('/page?q=chaise')->assertForbidden(); // banned after 3 detections

    $statistics = app(Statistics::class);
    $before = [$statistics->summary(Period::Day), $statistics->top('rule', Period::Day), $statistics->top('ip', Period::Week), count($statistics->recent(50))];
    expect($before[0]['current']['detected'])->toBe(3)
        ->and($before[0]['current']['banned'])->toBe(1)
        ->and($before[0]['current']['banned_hits'])->toBe(1);

    Cache::store($store)->flush();
    expect($statistics->summary(Period::Day)['current']['detected'] ?? 0)->toBe(0)
        ->and(app(BanManager::class)->state('127.0.0.1'))->toBeNull();

    $this->artisan('parry:import-logs', ['--force' => true])->expectsOutputToContain('Bans restored')->assertSuccessful();

    $after = [$statistics->summary(Period::Day), $statistics->top('rule', Period::Day), $statistics->top('ip', Period::Week), count($statistics->recent(50))];

    expect($after)->toBe($before)
        ->and(app(BanManager::class)->state('127.0.0.1')?->isBan())->toBeTrue()
        ->and(app(BanManager::class)->offenses('127.0.0.1'))->toBe(1);
})->with('stores');

it('is idempotent', function (): void {
    $this->parry(['stats.sample_rate' => 0.0]);
    writeLog($this->logDir, now()->format('Y-m-d'), [
        logEvent('blocked', '-10 minutes', ['reason' => 'rules', 'ip' => '203.0.113.5', 'path' => '/a', 'rules' => ['SQLI-001'], 'categories' => ['sqli']]),
    ]);

    $this->artisan('parry:import-logs', ['--force' => true])->assertSuccessful();
    $this->artisan('parry:import-logs', ['--force' => true])->assertSuccessful();

    $summary = app(Statistics::class)->summary(Period::Day);

    expect($summary['current'])->toMatchArray(['detected' => 1, 'blocked' => 1])
        ->and($summary['categories'])->toBe(['sqli' => 1])
        ->and(app(Statistics::class)->recent(10))->toHaveCount(1);
});

it('puts each event in its original time bucket and respects retention', function (): void {
    Carbon::setTestNow('2026-12-01 12:00:00');
    $this->parry(['stats.sample_rate' => 0.0]);

    $detection = static fn (string $time, string $ip): array => logEvent('detected', $time, ['reason' => 'rules', 'ip' => $ip, 'path' => '/p', 'rules' => ['XSS-001'], 'categories' => ['xss']]);
    $file = writeLog($this->logDir, '2026-11-30', [
        $detection('2026-12-01 11:30:00', '203.0.113.1'),
        $detection('2026-11-28 09:00:00', '203.0.113.2'),
        $detection('2026-06-01 09:00:00', '203.0.113.3'), // beyond the 90-day retention
    ]);

    $report = app(LogImporter::class)->import([$file]);
    $statistics = app(Statistics::class);

    expect($report)->toMatchArray(['events' => 2, 'skipped' => 1])
        ->and($statistics->summary(Period::Hour)['current']['detected'])->toBe(1)
        ->and($statistics->summary(Period::Day)['current']['detected'])->toBe(1)
        ->and($statistics->summary(Period::Week)['current']['detected'])->toBe(2)
        ->and(array_keys($statistics->top('ip', Period::Week)))->toEqualCanonicalizing(['203.0.113.1', '203.0.113.2']);
});

it('counts every kind of event like the live recording', function (): void {
    $this->parry(['stats.sample_rate' => 0.0]);
    $file = writeLog($this->logDir, now()->format('Y-m-d'), [
        logEvent('blocked', '-5 minutes', ['reason' => 'banned', 'ip' => '203.0.113.9', 'path' => '/x']),
        logEvent('rate_limited', '-5 minutes', ['reason' => 'flood', 'ip' => '203.0.113.8', 'path' => '/login']),
        logEvent('error', '-5 minutes', ['reason' => 'rules', 'message' => 'PCRE']),
        logEvent('error', '-5 minutes', ['message' => 'outside a request']),
        logEvent('detected', '-5 minutes', ['reason' => 'credential_stuffing', 'ip' => '203.0.113.7']),
        logEvent('message', '-5 minutes', ['message' => 'foreign']),
        '{not json',
        '{"action":"blocked"}',
    ]);

    $report = app(LogImporter::class)->import([$file]);

    expect(app(Statistics::class)->summary(Period::Day)['current'])->toMatchArray([
        'detected' => 0, 'blocked' => 1, 'banned_hits' => 1, 'rate_limited' => 1, 'errors' => 2,
    ])
        ->and(app(Statistics::class)->top('path', Period::Day))->toBe(['/login' => 1])
        ->and($report)->toMatchArray(['invalid' => 2, 'events' => 5])
        // Recent: incidents and abuse alerts, not errors outside a request.
        ->and(array_column(app(Statistics::class)->recent(10), 'action'))->toBe(['detected', 'error', 'rate_limited', 'blocked']);
});

it('restores only active bans, honoring later unbans and existing states', function (): void {
    $ban = static fn (string $ip, string $time, string $until, string $by = 'auto', int $offenses = 0): array => logEvent('banned', $time, ['reason' => 'rules', 'ip' => $ip, 'ban' => ['until' => Carbon::parse($until)->toIso8601String(), 'minutes' => 60, 'offenses' => $offenses, 'by' => $by, 'reason' => '5 detections in 10 min']]);

    // Files listed newest first: the order of the events decides, not the order of the files.
    $today = writeLog($this->logDir, now()->format('Y-m-d'), [
        logEvent('unbanned', '-10 minutes', ['ip' => '203.0.113.2', 'by' => 'admin']),
        $ban('2001:db8:1:2::99', '-5 minutes', '+55 minutes'),
    ]);
    $yesterday = writeLog($this->logDir, now()->subDay()->format('Y-m-d'), [
        $ban('203.0.113.1', '-20 minutes', '+40 minutes', 'auto', 1),
        $ban('203.0.113.2', '-30 minutes', '+30 minutes'),
        $ban('203.0.113.3', '-3 hours', '-2 hours'),
        $ban('203.0.113.4', '-20 minutes', '+40 minutes', 'admin'),
    ]);
    $bans = app(BanManager::class);
    $bans->allow('203.0.113.4', 10, 'Audit');

    $report = app(LogImporter::class)->import([$today, $yesterday]);

    expect($report['bans'])->toBe(2)
        ->and($bans->state('203.0.113.1')?->remainingSeconds())->toBeBetween(2390, 2400)
        ->and($bans->state('203.0.113.1')?->offenses)->toBe(1)
        ->and($bans->offenses('203.0.113.1'))->toBe(2)
        ->and($bans->state('2001:db8:1:2::1')?->isBan())->toBeTrue()
        ->and($bans->state('203.0.113.2'))->toBeNull()
        ->and($bans->state('203.0.113.3'))->toBeNull()
        ->and($bans->state('203.0.113.4')?->isBan())->toBeFalse()
        ->and(array_map(static fn ($s): string => $s->ip, $bans->active()))->toContain('203.0.113.1');
});

it('can skip bans and limit the imported days', function (): void {
    $this->parry(['stats.sample_rate' => 0.0]);
    writeLog($this->logDir, now()->format('Y-m-d'), [
        logEvent('banned', '-5 minutes', ['ip' => '203.0.113.1', 'ban' => ['until' => now()->addHour()->toIso8601String(), 'by' => 'auto', 'offenses' => 0]]),
        logEvent('detected', '-3 days', ['reason' => 'rules', 'ip' => '203.0.113.1', 'path' => '/p', 'rules' => ['XSS-001'], 'categories' => ['xss']]),
    ]);

    $this->artisan('parry:import-logs', ['--force' => true, '--no-bans' => true, '--days' => 1])->assertSuccessful();

    expect(app(BanManager::class)->state('203.0.113.1'))->toBeNull()
        ->and(app(Statistics::class)->summary(Period::Week)['current'])->toMatchArray(['banned' => 1, 'detected' => 0]);
});

it('asks for confirmation and reports unusable sources', function (): void {
    writeLog($this->logDir, now()->format('Y-m-d'), [logEvent('error', '-1 minute', ['reason' => 'rules'])]);

    $this->artisan('parry:import-logs')->expectsConfirmation('Current statistics and recent incidents will be replaced by those rebuilt from the logs. Continue?', 'no')->assertSuccessful();
    expect(app(Statistics::class)->summary(Period::Day)['current']['errors'] ?? 0)->toBe(0);

    $this->artisan('parry:import-logs', ['files' => ['/nonexistent/parry.log'], '--force' => true])->expectsOutputToContain('Unreadable')->assertFailed();

    config()->set('logging.channels.parry', ['driver' => 'stderr']);
    $this->artisan('parry:import-logs', ['--force' => true])->expectsOutputToContain('does not write to a file')->assertFailed();
});
