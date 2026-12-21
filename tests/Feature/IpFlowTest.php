<?php

declare(strict_types=1);

use Illuminate\Cache\Repository;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Route;
use Loogaroo\Parry\Engine\Action;
use Loogaroo\Parry\Engine\Firewall;
use Loogaroo\Parry\Http\Middleware\ParryMiddleware;
use Loogaroo\Parry\Ip\BanManager;
use Loogaroo\Parry\Tests\Fixtures\Cache\SpyStore;

beforeEach(function (): void {
    $this->parry(['mode' => 'block']);

    Route::middleware(ParryMiddleware::class)->group(function (): void {
        Route::match(['GET', 'POST'], '/search', fn () => 'ok');
        Route::post('/login', fn () => 'logged in');
    });
});

function requestFrom(string $ip, string $uri = '/search', string $method = 'GET', array $params = []): Request
{
    return Request::create($uri, $method, $params, [], [], ['REMOTE_ADDR' => $ip, 'HTTP_USER_AGENT' => 'Mozilla/5.0 (X11; Linux x86_64) Firefox/125.0']);
}

function attack(string $ip): Request
{
    return requestFrom($ip, '/search?q='.urlencode('1 union select password from users'));
}

it('does not inspect allowlisted IPs', function (): void {
    $this->parry(['ip.allowlist' => ['192.0.2.0/24']]);

    $verdict = app(Firewall::class)->process(attack('192.0.2.7'));

    expect($verdict?->action)->toBe(Action::Allow)
        ->and($verdict?->reason)->toBe('allowlist')
        ->and($verdict?->hasDetections())->toBeFalse();
});

it('does not inspect a temporarily allowed IP', function (): void {
    app(BanManager::class)->allow('198.51.100.1', 10);

    expect(app(Firewall::class)->process(attack('198.51.100.1'))?->reason)->toBe('allowlist');
});

it('blocks blocklisted IPs without inspection, even in detect mode', function (): void {
    $this->parry(['mode' => 'detect', 'ip.blocklist' => ['203.0.113.0/24', '2001:db8:bad::/48']]);

    $verdict = app(Firewall::class)->process(requestFrom('203.0.113.9'));

    expect($verdict?->action)->toBe(Action::Block)
        ->and($verdict?->reason)->toBe('blocklist')
        ->and($verdict?->incidentId)->not->toBeNull()
        ->and(app(Firewall::class)->process(requestFrom('2001:db8:bad::1'))?->reason)->toBe('blocklist');
});

it('blocks a banned IP without inspection', function (): void {
    app(BanManager::class)->ban('198.51.100.2', 10, 'Manuel');

    $verdict = app(Firewall::class)->process(requestFrom('198.51.100.2'));

    expect($verdict?->action)->toBe(Action::Block)
        ->and($verdict?->reason)->toBe('banned')
        ->and($verdict?->ban?->reason)->toBe('Manuel')
        ->and($verdict?->hasDetections())->toBeFalse();
});

it('bans an attacker automatically (after the response) then blocks their next requests', function (): void {
    $this->parry(['ip.auto_ban.threshold' => 3]);
    $attack = '/search?q='.urlencode('1 union select password from users');

    foreach (range(1, 2) as $_) {
        $this->call('GET', $attack, [], [], [], ['REMOTE_ADDR' => '198.51.100.3'])->assertForbidden();
        expect(app(BanManager::class)->state('198.51.100.3'))->toBeNull();
    }

    $this->call('GET', $attack, [], [], [], ['REMOTE_ADDR' => '198.51.100.3'])->assertForbidden();

    expect(app(BanManager::class)->state('198.51.100.3')?->by)->toBe('auto')
        ->and(app(Firewall::class)->process(requestFrom('198.51.100.3'))?->reason)->toBe('banned');

    $this->call('GET', '/search', [], [], [], ['REMOTE_ADDR' => '198.51.100.3'])->assertForbidden();
});

it('does not ban automatically in detect mode', function (): void {
    $this->parry(['mode' => 'detect', 'ip.auto_ban.threshold' => 1]);

    $this->call('GET', '/search?q='.urlencode('1 union select password from users'), [], [], [], ['REMOTE_ADDR' => '198.51.100.4'])->assertOk();

    expect(app(BanManager::class)->state('198.51.100.4'))->toBeNull();
});

it('rate-limits sensitive path groups with a 429 and Retry-After', function (): void {
    $this->parry(['flood.groups' => ['auth' => ['paths' => ['login'], 'methods' => ['POST'], 'max' => 3, 'decay' => 60]]]);

    foreach (range(1, 3) as $_) {
        $this->call('POST', '/login', [], [], [], ['REMOTE_ADDR' => '198.51.100.5'])->assertOk();
    }

    $this->call('POST', '/login', [], [], [], ['REMOTE_ADDR' => '198.51.100.5'])
        ->assertStatus(429)
        ->assertHeader('Retry-After');

    // Another IP, or another method: not affected.
    $this->call('POST', '/login', [], [], [], ['REMOTE_ADDR' => '198.51.100.6'])->assertOk();
    $this->call('GET', '/search', [], [], [], ['REMOTE_ADDR' => '198.51.100.5'])->assertOk();
});

it('applies the per-IP and global limits', function (): void {
    $this->parry(['flood.groups' => [], 'flood.per_ip' => ['max' => 2, 'decay' => 60]]);

    $first = app(Firewall::class)->process(requestFrom('198.51.100.7'));
    app(Firewall::class)->process(requestFrom('198.51.100.7'));
    $third = app(Firewall::class)->process(requestFrom('198.51.100.7'));

    expect($first?->action)->toBe(Action::Allow)
        ->and($third?->action)->toBe(Action::RateLimit)
        ->and($third?->limit)->toBe('ip')
        ->and($third?->retryAfter)->toBeGreaterThan(0);

    $this->parry(['flood.per_ip' => null, 'flood.global' => ['max' => 1, 'decay' => 60]]);
    Cache::flush();

    app(Firewall::class)->process(requestFrom('198.51.100.8'));
    expect(app(Firewall::class)->process(requestFrom('198.51.100.9'))?->limit)->toBe('global');
});

it('reports flooding without blocking in detect mode', function (): void {
    $this->parry(['mode' => 'detect', 'flood.groups' => [], 'flood.per_ip' => ['max' => 1, 'decay' => 60]]);

    app(Firewall::class)->process(requestFrom('198.51.100.10'));
    $verdict = app(Firewall::class)->process(requestFrom('198.51.100.10'));

    expect($verdict?->action)->toBe(Action::Log)
        ->and($verdict?->reason)->toBe('flood')
        ->and($verdict?->interrupts())->toBeFalse();
});

it('writes nothing to the cache for a clean request', function (): void {
    $spy = new SpyStore;
    Cache::extend('spy', fn () => new Repository($spy));
    config()->set('cache.stores.spy', ['driver' => 'spy']);
    $this->parry(['cache.store' => 'spy']);

    foreach (range(1, 20) as $i) {
        $verdict = app(Firewall::class)->process(requestFrom('192.0.2.'.$i, '/search', 'POST', [
            'nom' => 'Dupont', 'message' => "Aujourd'hui, l'équipe sélectionne les candidats.", 'email' => 'a@b.fr',
        ]));
        expect($verdict?->hasDetections())->toBeFalse();
    }

    expect($spy->writes)->toBe([])
        // A single read per request: the IP state.
        ->and($spy->reads)->toHaveCount(20);
});

it('writes to the cache only on detection, and not in handle()', function (): void {
    $spy = new SpyStore;
    Cache::extend('spy', fn () => new Repository($spy));
    config()->set('cache.stores.spy', ['driver' => 'spy']);
    $this->parry(['cache.store' => 'spy', 'stats.sample_rate' => 0.0]);

    // handle() alone: no write, even for an attack.
    app(Firewall::class)->process(attack('192.0.2.99'));
    expect($spy->writes)->toBe([]);

    // Full request: auto-ban counting and statistics in terminate().
    $this->call('GET', '/search?q='.urlencode('1 union select password from users'), [], [], [], ['REMOTE_ADDR' => '192.0.2.99'])->assertForbidden();
    expect($spy->writes)->not->toBe([]);

    // Full clean request (no sampling): still no new write.
    $count = count($spy->writes);
    $this->call('GET', '/search?q=chaise', [], [], [], ['REMOTE_ADDR' => '192.0.2.98'])->assertOk();
    expect($spy->writes)->toHaveCount($count);
});
