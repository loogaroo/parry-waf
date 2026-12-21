<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Route;
use Loogaroo\Parry\Events\AttackDetected;
use Loogaroo\Parry\Events\IpBanned;
use Loogaroo\Parry\Events\RequestBlocked;
use Loogaroo\Parry\Http\Middleware\ParryMiddleware;
use Loogaroo\Parry\Ip\BanManager;

beforeEach(function (): void {
    $this->parry(['mode' => 'block', 'ip.auto_ban.threshold' => 2]);
    Route::middleware(ParryMiddleware::class)->match(['GET', 'POST'], '/page', fn () => 'ok');
});

it('dispatches AttackDetected and RequestBlocked for a blocked attack', function (): void {
    Event::fake([AttackDetected::class, RequestBlocked::class, IpBanned::class]);

    $this->post('/page', ['q' => '1 union select password from users'], ['REMOTE_ADDR' => '203.0.113.1'])->assertForbidden();

    Event::assertDispatched(AttackDetected::class, static fn (AttackDetected $e): bool => $e->rules === ['SQLI-001'] && $e->blocked && $e->path === '/page' && $e->score === 5);
    Event::assertDispatched(RequestBlocked::class, static fn (RequestBlocked $e): bool => $e->reason === 'rules' && $e->ip === '203.0.113.1');
    Event::assertNotDispatched(IpBanned::class);
});

it('dispatches only AttackDetected in detect mode', function (): void {
    Event::fake([AttackDetected::class, RequestBlocked::class]);
    $this->parry(['mode' => 'detect']);

    $this->post('/page', ['q' => '<script>alert(1)</script>'])->assertOk();

    Event::assertDispatched(AttackDetected::class, static fn (AttackDetected $e): bool => ! $e->blocked);
    Event::assertNotDispatched(RequestBlocked::class);
});

it('dispatches nothing for a clean request', function (): void {
    Event::fake([AttackDetected::class, RequestBlocked::class, IpBanned::class]);

    $this->post('/page', ['q' => "Aujourd'hui, l'équipe"])->assertOk();

    Event::assertNothingDispatched();
});

it('dispatches IpBanned for an automatic ban, then does not notify every refused request', function (): void {
    Event::fake([IpBanned::class, RequestBlocked::class]);

    $this->post('/page', ['q' => '1 union select a from b']);
    $this->post('/page', ['q' => '1 union select a from b']);

    Event::assertDispatched(IpBanned::class, static fn (IpBanned $e): bool => $e->automatic && $e->ip === '127.0.0.1' && $e->ban->by === 'auto');
    Event::assertDispatchedTimes(RequestBlocked::class, 2);

    $this->get('/page')->assertForbidden();
    Event::assertDispatchedTimes(RequestBlocked::class, 2);

    $this->parry(['logging.banned_requests' => true]);
    $this->get('/page')->assertForbidden();
    Event::assertDispatched(RequestBlocked::class, static fn (RequestBlocked $e): bool => $e->reason === 'banned');
});

it('dispatches IpBanned for a manual ban', function (): void {
    Event::fake([IpBanned::class]);

    app(BanManager::class)->ban('192.0.2.1', 5, 'Abus', 'console');

    Event::assertDispatched(IpBanned::class, static fn (IpBanned $e): bool => ! $e->automatic && $e->ban->reason === 'Abus');
});

it('never breaks the request because of a failing listener', function (): void {
    Event::listen(AttackDetected::class, static fn () => throw new RuntimeException('Listener KO'));
    Event::listen(IpBanned::class, static fn () => throw new RuntimeException('Listener KO'));

    $this->post('/page', ['q' => '1 union select a from b'])->assertForbidden();
    $this->post('/page', ['q' => '1 union select a from b'])->assertForbidden();

    expect(app(BanManager::class)->state('127.0.0.1'))->not->toBeNull();
});

it('has serializable events (queued listeners)', function (): void {
    Event::fake([AttackDetected::class]);

    $this->post('/page', ['q' => '1 union select a from b']);

    Event::assertDispatched(AttackDetected::class, static fn (AttackDetected $e): bool => unserialize(serialize($e)) instanceof AttackDetected);
});

it('shows a dedicated 429 page', function (): void {
    $this->parry(['flood.groups' => ['all' => ['paths' => ['page'], 'methods' => [], 'max' => 1, 'decay' => 60]]]);

    $this->get('/page');
    $this->get('/page')->assertStatus(429)->assertSee('Too many requests')->assertDontSee('parry', false);
});
