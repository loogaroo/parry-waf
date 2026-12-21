<?php

declare(strict_types=1);

use Illuminate\Contracts\Http\Kernel;
use Illuminate\Http\Middleware\TrustProxies;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;
use Illuminate\Testing\TestResponse;
use Loogaroo\Parry\Http\Middleware\ParryMiddleware;
use Loogaroo\Parry\Ip\BanManager;
use Loogaroo\Parry\Stats\Statistics;

const PROXY = '10.0.0.5';
const VISITOR = '203.0.113.10';
const ATTACK = '/search?q=1%27%20union%20select%20password%20from%20users--';

final class CustomTrustProxies extends TrustProxies
{
    protected $proxies = [PROXY];
}

/** Same state as a new PHP-FPM process: no trusted proxy known yet. */
function freshProcess(): void
{
    Request::setTrustedProxies([], Request::HEADER_X_FORWARDED_FOR);
}

beforeEach(function (): void {
    freshProcess();
    TrustProxies::at([PROXY]);
    $this->useCacheStore('array')->parry(['mode' => 'block']);
    $this->app->make(Kernel::class)->prependMiddleware(ParryMiddleware::class);
    Route::get('/search', fn (Request $request): string => (string) $request->ip());

    $this->visit = function (string $url, string $remote = PROXY, string $client = VISITOR): TestResponse {
        freshProcess();

        return $this->withServerVariables(['REMOTE_ADDR' => $remote])->get($url, ['X-Forwarded-For' => $client]);
    };
});

afterEach(function (): void {
    TrustProxies::flushState();
    freshProcess();
});

/** @return list<string> */
function recordedIps(): array
{
    return array_values(array_unique(array_column(app(Statistics::class)->repository()->recent(50), 'ip')));
}

it('records the visitor, not the proxy, whether the request is blocked or not', function (string $mode): void {
    $this->parry(['mode' => $mode]);

    ($this->visit)(ATTACK)->assertStatus($mode === 'block' ? 403 : 200);

    expect(recordedIps())->toBe([VISITOR]);
})->with(['detect', 'block']);

it('bans the visitor without blocking the others behind the same proxy', function (): void {
    $this->parry(['ip.auto_ban.threshold' => 2]);

    ($this->visit)(ATTACK);
    ($this->visit)(ATTACK);

    expect(array_map(static fn ($state): string => $state->ip, app(BanManager::class)->active()))->toBe([VISITOR]);
    ($this->visit)('/search?q=chair')->assertForbidden();
    ($this->visit)('/search?q=chair', client: '203.0.113.20')->assertOk()->assertSee('203.0.113.20');
});

it('ignores X-Forwarded-For from an untrusted address', function (): void {
    ($this->visit)(ATTACK, remote: '198.51.100.7');

    expect(recordedIps())->toBe(['198.51.100.7']);
});

it('uses the TrustProxies subclass of the application', function (): void {
    TrustProxies::flushState();
    $this->app->make(Kernel::class)->setGlobalMiddleware([ParryMiddleware::class, CustomTrustProxies::class]);

    ($this->visit)(ATTACK)->assertForbidden();

    expect(recordedIps())->toBe([VISITOR]);
});
