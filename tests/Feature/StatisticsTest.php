<?php

declare(strict_types=1);

use Illuminate\Http\Request;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Route;
use Loogaroo\Parry\Engine\Action;
use Loogaroo\Parry\Engine\Category;
use Loogaroo\Parry\Engine\Detection;
use Loogaroo\Parry\Engine\Verdict;
use Loogaroo\Parry\Http\Middleware\ParryMiddleware;
use Loogaroo\Parry\Ip\BanManager;
use Loogaroo\Parry\Ip\IpState;
use Loogaroo\Parry\Stats\CacheStatsRepository;
use Loogaroo\Parry\Stats\Contracts\StatsRepository;
use Loogaroo\Parry\Stats\Period;
use Loogaroo\Parry\Stats\RedisStatsRepository;
use Loogaroo\Parry\Stats\Statistics;

dataset('stores', ['array', 'file', 'database', 'redis']);

function stats(): Statistics
{
    return app(Statistics::class);
}

function detectionVerdict(Action $action = Action::Block, array $rules = ['SQLI-001' => Category::SqlInjection], ?IpState $ban = null): Verdict
{
    $detections = [];
    foreach ($rules as $id => $category) {
        $detections[] = new Detection($id, $category, 5, 'query.q', 'x');
    }

    return new Verdict($action, 5 * count($rules), $detections, '01JTEST00000000000000000000', reason: 'rules', ban: $ban);
}

function fromIp(string $ip, string $path = '/search'): Request
{
    return Request::create($path, 'GET', [], [], [], ['REMOTE_ADDR' => $ip]);
}

afterEach(function (): void {
    Carbon::setTestNow();
});

it('picks the Redis strategy for a Redis store, the generic one otherwise', function (string $store, string $class): void {
    $this->useCacheStore($store);

    expect(app(StatsRepository::class))->toBeInstanceOf($class);
})->with([
    ['array', CacheStatsRepository::class],
    ['file', CacheStatsRepository::class],
    ['database', CacheStatsRepository::class],
    ['redis', RedisStatsRepository::class],
]);

it('counts detections, blocks, categories and tops', function (string $store): void {
    $this->useCacheStore($store);

    stats()->recordVerdict(fromIp('192.0.2.1'), detectionVerdict());
    stats()->recordVerdict(fromIp('192.0.2.1', '/login'), detectionVerdict(Action::Log, ['XSS-001' => Category::Xss, 'SQLI-002' => Category::SqlInjection]));
    stats()->recordVerdict(fromIp('192.0.2.2'), detectionVerdict());

    $summary = stats()->summary(Period::Day);

    expect($summary['current'])->toMatchArray(['detected' => 3, 'blocked' => 2, 'rate_limited' => 0, 'requests' => 0])
        ->and($summary['categories'])->toBe(['sqli' => 3, 'xss' => 1])
        ->and(stats()->top('ip', Period::Day))->toBe(['192.0.2.1' => 2, '192.0.2.2' => 1])
        ->and(stats()->top('rule', Period::Week))->toBe(['SQLI-001' => 2, 'XSS-001' => 1, 'SQLI-002' => 1])
        ->and(stats()->top('path', Period::Hour))->toBe(['/search' => 2, '/login' => 1]);

    foreach ([Period::Hour, Period::Week, Period::Month] as $period) {
        expect(stats()->summary($period)['current']['detected'])->toBe(3);
    }
})->with('stores');

it('produces a time series per bar', function (string $store): void {
    $this->useCacheStore($store);
    Carbon::setTestNow(Carbon::parse('2026-05-12 15:47:00'));

    stats()->recordVerdict(fromIp('192.0.2.1'), detectionVerdict());
    Carbon::setTestNow(Carbon::parse('2026-05-12 15:41:00'));
    stats()->recordVerdict(fromIp('192.0.2.1'), detectionVerdict(Action::Log));
    Carbon::setTestNow(Carbon::parse('2026-05-12 15:47:30'));

    $hour = stats()->series(Period::Hour);
    $day = stats()->series(Period::Day);

    expect($hour)->toHaveCount(12)
        ->and($hour[11]['values'])->toBe(['detected' => 1, 'blocked' => 1])
        ->and($hour[10]['values'])->toBe(['detected' => 1, 'blocked' => 0])
        ->and($hour[11]['start']->format('H:i'))->toBe('15:43')
        ->and($day)->toHaveCount(24)
        ->and($day[23]['values'])->toBe(['detected' => 2, 'blocked' => 1])
        ->and($day[23]['start']->format('H'))->toBe('15')
        ->and(stats()->series(Period::Month))->toHaveCount(30);
})->with('stores');

it('compares with the previous period', function (string $store): void {
    $this->useCacheStore($store);

    Carbon::setTestNow(Carbon::parse('2026-05-10 12:00:00'));
    stats()->recordVerdict(fromIp('192.0.2.1'), detectionVerdict());
    stats()->recordVerdict(fromIp('192.0.2.1'), detectionVerdict());

    Carbon::setTestNow(Carbon::parse('2026-05-11 12:30:00'));
    stats()->recordVerdict(fromIp('192.0.2.1'), detectionVerdict());

    $summary = stats()->summary(Period::Day);

    expect($summary['current']['detected'])->toBe(1)
        ->and($summary['previous']['detected'])->toBe(2);
})->with('stores');

it('extrapolates the sampled request counter', function (string $store): void {
    $this->useCacheStore($store)->parry(['stats.sample_rate' => 0.01]);

    stats()->recordSample();
    stats()->recordSample();

    expect(stats()->summary(Period::Hour)['current']['requests'])->toBe(200);
})->with('stores');

it('counts bans, banned IP requests, flood and errors', function (): void {
    $ban = new IpState('192.0.2.9', IpState::BAN, time() + 60, 'auto', 'auto', time());

    stats()->recordVerdict(fromIp('192.0.2.9'), detectionVerdict(ban: $ban));
    stats()->recordVerdict(fromIp('192.0.2.9'), new Verdict(Action::Block, incidentId: 'x', reason: 'banned', ban: $ban));
    stats()->recordVerdict(fromIp('192.0.2.9'), new Verdict(Action::Block, incidentId: 'x', reason: 'blocklist'));
    stats()->recordVerdict(fromIp('192.0.2.8', '/login'), new Verdict(Action::RateLimit, incidentId: 'x', retryAfter: 10, reason: 'flood', limit: 'group:auth'));
    stats()->recordVerdict(fromIp('192.0.2.7'), new Verdict(Action::Allow, errors: ['PCRE error']));
    stats()->recordBan();

    expect(stats()->summary(Period::Day)['current'])->toMatchArray([
        'detected' => 1, 'blocked' => 3, 'banned' => 2, 'banned_hits' => 2, 'rate_limited' => 1, 'errors' => 1,
    ])->and(stats()->top('ip', Period::Day))->toBe(['192.0.2.9' => 1, '192.0.2.8' => 1]);
});

it('caps the tops', function (string $store): void {
    $this->useCacheStore($store)->parry(['stats.top_size' => 10]);

    foreach (range(1, 15) as $i) {
        stats()->recordVerdict(fromIp('192.0.2.'.$i), detectionVerdict());
    }

    expect(count(stats()->top('ip', Period::Day, 100)))->toBeLessThanOrEqual(10)
        ->and(count(stats()->top('ip', Period::Day, 100)))->toBeGreaterThanOrEqual(9);
})->with('stores');

it('keeps recent incidents in a ring buffer', function (string $store): void {
    $this->useCacheStore($store)->parry(['stats.recent_size' => 10]);

    foreach (range(1, 25) as $i) {
        stats()->recordVerdict(fromIp('192.0.2.1'), detectionVerdict(), [['incident_id' => "INC{$i}", 'action' => 'blocked', 'ip' => '192.0.2.1']]);
    }

    $recent = stats()->recent(50);

    expect(array_column($recent, 'incident_id'))->toBe(['INC25', 'INC24', 'INC23', 'INC22', 'INC21', 'INC20', 'INC19', 'INC18', 'INC17', 'INC16'])
        ->and(stats()->incident('INC20')['action'] ?? null)->toBe('blocked')
        ->and(stats()->incident('INC3'))->toBeNull();
})->with('stores');

it('filters recent incidents', function (): void {
    $events = [
        ['incident_id' => 'A', 'action' => 'blocked', 'ip' => '192.0.2.1', 'path' => '/login', 'categories' => ['sqli'], 'rules' => ['SQLI-001'], 'timestamp' => '2026-05-12T10:00:00.000+02:00'],
        ['incident_id' => 'B', 'action' => 'detected', 'ip' => '192.0.2.2', 'path' => '/search', 'categories' => ['xss'], 'rules' => ['XSS-001'], 'timestamp' => '2026-05-12T11:00:00.000+02:00'],
        ['incident_id' => 'C', 'action' => 'banned', 'ip' => '192.0.2.1', 'path' => '/login', 'timestamp' => '2026-05-12T12:00:00.000+02:00'],
    ];
    foreach ($events as $event) {
        app(StatsRepository::class)->pushRecent($event);
    }

    $ids = static fn (array $filters): array => array_column(stats()->recent(50, $filters), 'incident_id');

    expect($ids([]))->toBe(['C', 'B', 'A'])
        ->and($ids(['action' => 'blocked']))->toBe(['A'])
        ->and($ids(['category' => 'xss']))->toBe(['B'])
        ->and($ids(['ip' => '192.0.2.1']))->toBe(['C', 'A'])
        ->and($ids(['q' => 'SEARCH']))->toBe(['B'])
        ->and($ids(['q' => 'xss-001']))->toBe(['B'])
        ->and($ids(['since' => strtotime('2026-05-12T10:30:00+02:00')]))->toBe(['C', 'B'])
        ->and(stats()->recent(1))->toHaveCount(1);
});

it('clears all statistics', function (string $store): void {
    $this->useCacheStore($store);

    stats()->recordVerdict(fromIp('192.0.2.1'), detectionVerdict(), [['incident_id' => 'X', 'action' => 'blocked']]);
    stats()->clear();

    expect(stats()->summary(Period::Day)['current']['detected'])->toBe(0)
        ->and(stats()->top('ip', Period::Day))->toBe([])
        ->and(stats()->recent(10))->toBe([]);

    stats()->recordVerdict(fromIp('192.0.2.1'), detectionVerdict());
    expect(stats()->summary(Period::Day)['current']['detected'])->toBe(1);
})->with('stores');

describe('middleware integration', function (): void {
    beforeEach(function (): void {
        $this->parry(['mode' => 'block', 'stats.sample_rate' => 0.0]);
        Route::middleware(ParryMiddleware::class)->get('/page', fn () => 'ok');
    });

    it('records the incident and adds it to the recent incidents (masked)', function (): void {
        $this->get('/page?password='.urlencode("' or '1'='1").'&q='.urlencode('1 union select a from b'))->assertForbidden();

        $recent = stats()->recent(10);

        expect(stats()->summary(Period::Day)['current'])->toMatchArray(['detected' => 1, 'blocked' => 1])
            ->and($recent)->toHaveCount(1)
            ->and($recent[0]['action'])->toBe('blocked')
            ->and(json_encode($recent[0]))->not->toContain("'1'='1");
    });

    it('records nothing for a clean request without sampling', function (): void {
        $this->get('/page?q=chaise')->assertOk();

        expect(stats()->summary(Period::Day)['current']['requests'])->toBe(0)
            ->and(stats()->recent(10))->toBe([]);
    });

    it('samples analyzed requests', function (): void {
        $this->parry(['stats.sample_rate' => 1.0]);

        $this->get('/page?q=chaise')->assertOk();
        $this->get('/page?q=table')->assertOk();

        expect(stats()->summary(Period::Day)['current']['requests'])->toBe(2);
    });

    it('counts requests from a banned IP without logging them', function (): void {
        app(BanManager::class)->ban('127.0.0.1', 5);

        $this->get('/page')->assertForbidden();

        expect(stats()->summary(Period::Day)['current'])->toMatchArray(['banned_hits' => 1, 'blocked' => 1])
            ->and(stats()->recent(10))->toBe([]);
    });

    it('records nothing when statistics are disabled', function (): void {
        $this->parry(['stats.enabled' => false]);

        $this->get('/page?q='.urlencode('1 union select a from b'))->assertForbidden();

        $this->parry(['stats.enabled' => true]);
        expect(stats()->summary(Period::Day)['current']['detected'])->toBe(0);
    });
});
