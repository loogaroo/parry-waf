<?php

declare(strict_types=1);

use Illuminate\Contracts\Http\Kernel;
use Illuminate\Support\Facades\Route;
use Loogaroo\Parry\Http\Middleware\ParryMiddleware;
use Loogaroo\Parry\ParryServiceProvider;
use Loogaroo\Parry\Support\Ulid;
use Loogaroo\Parry\Tests\Fixtures\Rules\FakeSqlRule;
use Loogaroo\Parry\Tests\Fixtures\Rules\FakeXssRule;
use Loogaroo\Parry\Tests\Fixtures\Rules\ThrowingRule;

beforeEach(function (): void {
    $this->parry(['mode' => 'block'])
        ->withRules([FakeSqlRule::class, FakeXssRule::class, ThrowingRule::class]);

    Route::middleware(ParryMiddleware::class)->group(function (): void {
        Route::get('/search', fn () => 'results');
        Route::post('/posts', fn () => 'created');
        Route::get('/stripe/webhook', fn () => 'webhook');
        Route::get('/assets/app.css', fn () => 'css');
        Route::get('/parry', fn () => 'admin');
        Route::get('/explode', fn () => throw new RuntimeException('Application failure'));
    });
});

it('lets a clean request through', function (): void {
    $this->get('/search?q=chaise')->assertOk()->assertSee('results');
});

it('blocks an attack with a neutral page containing the incident identifier', function (): void {
    $response = $this->get('/search?q='.urlencode('1 union select password'));

    $response->assertForbidden()
        ->assertHeader('Cache-Control', 'no-store, private')
        ->assertDontSee('TEST-001')
        ->assertDontSee('union', false)
        ->assertDontSee('parry', false);

    preg_match('/[0-7][0-9A-HJKMNP-TV-Z]{25}/', (string) $response->getContent(), $m);
    expect(Ulid::isValid($m[0] ?? ''))->toBeTrue();
});

it('responds with JSON when the client expects it', function (): void {
    $response = $this->getJson('/search?q='.urlencode('1 union select password'));

    $response->assertForbidden()->assertJsonStructure(['message', 'incident_id'])
        ->assertJsonMissing(['rule' => 'TEST-001']);

    expect(array_keys((array) $response->json()))->toBe(['message', 'incident_id']);
});

it('uses the configured status code', function (): void {
    $this->parry(['response.status' => 406]);

    $this->get('/search?q='.urlencode('1 union select password'))->assertStatus(406);
});

it('lets requests through in detect mode', function (): void {
    $this->parry(['mode' => 'detect']);

    $this->get('/search?q='.urlencode('1 union select password'))->assertOk();
});

it('does nothing in off mode', function (): void {
    $this->parry(['mode' => 'off']);

    $this->get('/search?q='.urlencode('1 union select password'))->assertOk();
});

it('does not inspect excluded paths, static files or the admin', function (): void {
    $this->parry(['exclusions.paths' => ['stripe/webhook']]);

    $attack = '?q='.urlencode('1 union select password');

    $this->get('/stripe/webhook'.$attack)->assertOk();
    $this->get('/assets/app.css'.$attack)->assertOk();
    $this->get('/parry'.$attack)->assertOk();
    $this->get('/search'.$attack)->assertForbidden();
});

it('lets the request through when the WAF fails open', function (): void {
    $this->get('/search?q=boom!')->assertOk()->assertSee('results');
});

it('blocks the request when the WAF fails closed', function (): void {
    $this->parry(['fail_open' => false]);

    $this->get('/search?q=boom!')->assertForbidden();
});

it('never hides application exceptions', function (): void {
    $this->withoutExceptionHandling();

    $this->get('/explode');
})->throws(RuntimeException::class, 'Application failure');

it('does not hide application exceptions for an excluded request', function (): void {
    $this->withoutExceptionHandling();
    $this->parry(['mode' => 'off']);

    $this->get('/explode');
})->throws(RuntimeException::class, 'Application failure');

it('registers itself at the top of the stack when auto_register is on', function (): void {
    /** @var Illuminate\Foundation\Http\Kernel $kernel */
    $kernel = app(Kernel::class);

    expect($kernel->hasMiddleware(ParryMiddleware::class))->toBeFalse();

    config()->set('parry.auto_register', true);
    (new ParryServiceProvider(app()))->boot();
    (new ParryServiceProvider(app()))->boot();

    expect($kernel->hasMiddleware(ParryMiddleware::class))->toBeTrue()
        ->and(array_count_values($kernel->getGlobalMiddleware())[ParryMiddleware::class])->toBe(1)
        ->and($kernel->getGlobalMiddleware()[0])->toBe(ParryMiddleware::class);
});
