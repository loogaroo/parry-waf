<?php

declare(strict_types=1);

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Route;
use Loogaroo\Parry\Engine\Firewall;
use Loogaroo\Parry\Engine\Verdict;
use Loogaroo\Parry\Events\AttackDetected;
use Loogaroo\Parry\Events\IpBanned;
use Loogaroo\Parry\Http\Middleware\ParryMiddleware;

beforeEach(function (): void {
    config()->set('app.key', 'base64:'.base64_encode(random_bytes(32)));
    $this->app->forgetInstance('encrypter');
    $this->parry(['mode' => 'block']);
});

/**
 * Snapshot as Livewire 3 / 4 produces it: JSON, HMAC-SHA256 checksum keyed
 * with APP_KEY, "memo.children" left out of the signature.
 *
 * @param  array<string, mixed>  $data
 * @param  array<string, mixed>  $children
 */
function livewireSnapshot(array $data, array $children = [], ?string $checksum = null): string
{
    $snapshot = [
        'data' => $data,
        'memo' => ['id' => 'Xk9pQ2rT7vLm3NbC8dEf', 'name' => 'posts.create-post', 'path' => 'admin/posts/create', 'method' => 'GET',
            'children' => $children, 'scripts' => [], 'assets' => [], 'errors' => [], 'locale' => 'en'],
    ];

    $signed = $snapshot;
    unset($signed['memo']['children']);
    $snapshot['checksum'] = $checksum ?? hash_hmac('sha256', (string) json_encode($signed), app('encrypter')->getKey());

    return (string) json_encode($snapshot);
}

/**
 * @param  array<string, mixed>  $updates
 * @param  list<array<string, mixed>>  $calls
 */
function livewireUpdate(string $snapshot, array $updates = [], array $calls = [], string $path = '/livewire/update'): Verdict
{
    $body = json_encode(['_token' => 'Zx8sk2LmQp1', 'components' => [['snapshot' => $snapshot, 'updates' => $updates, 'calls' => $calls]]]);

    return app(Firewall::class)->inspect(Request::create($path, 'POST', [], [], [], [
        'HTTP_USER_AGENT' => 'Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0',
        'CONTENT_TYPE' => 'application/json',
        'HTTP_X_LIVEWIRE' => '1',
    ], (string) $body));
}

$text = ['comment' => 'Select the best option from the list, then drop me a line: it\'s <b>great</b> & "fun" -- ok?'];

it('skips a signed snapshot (JSON quotes made the text look like an injection)', function () use ($text): void {
    expect(livewireUpdate(livewireSnapshot($text))->hasDetections())->toBeFalse();

    $this->parry(['inspection.livewire.enabled' => false]);

    expect(livewireUpdate(livewireSnapshot($text))->ruleIds())->toContain('SQLI-012');
});

it('does not report a large signed snapshot as partially inspected', function (): void {
    $rows = array_map(static fn (int $i): array => ['id' => $i, 'name' => "Product {$i}", 'description' => str_repeat('Lorem ipsum dolor sit amet. ', 5)], range(1, 200));

    expect(livewireUpdate(livewireSnapshot(['rows' => [$rows, ['s' => 'arr']]]), [], [['path' => '', 'method' => 'nextPage', 'params' => ['page']]])->hasDetections())->toBeFalse();
});

it('recognizes the Livewire 4 endpoint', function () use ($text): void {
    expect(livewireUpdate(livewireSnapshot($text), path: '/livewire-3f9a1c2e/update')->hasDetections())->toBeFalse();
});

it('still inspects updates and call parameters', function (): void {
    $snapshot = livewireSnapshot(['search' => '']);

    expect(livewireUpdate($snapshot, ['search' => "1' union select password from users--"])->ruleIds())->toContain('SQLI-001')
        ->and(livewireUpdate($snapshot, [], [['path' => '', 'method' => 'save', 'params' => ['<script>alert(1)</script>']]])->categories())->toContain('xss');
});

it('inspects memo.children, which the signature does not cover', function (): void {
    $verdict = livewireUpdate(livewireSnapshot([], ['lw-1' => ['div onmouseover=alert(1)', 'Ab12']]));

    expect($verdict->categories())->toContain('xss');
});

it('inspects a snapshot with an invalid signature value by value', function () use ($text): void {
    $forged = livewireSnapshot(['q' => "1' union select password from users--"], checksum: str_repeat('0', 64));
    $verdict = livewireUpdate($forged);

    expect($verdict->ruleIds())->toContain('SQLI-001')
        ->and(array_map(static fn ($d): string => $d->target, $verdict->detections))->toContain('body.components.0.snapshot.data.q')
        // Decoded: ordinary text no longer looks like an injection.
        ->and(livewireUpdate(livewireSnapshot($text, checksum: str_repeat('0', 64)))->hasDetections())->toBeFalse();
});

it('leaves the same body on another path untouched', function () use ($text): void {
    expect(livewireUpdate(livewireSnapshot($text), path: '/api/comments')->ruleIds())->toContain('SQLI-012');
});

it('decodes the snapshot when the application has no key', function () use ($text): void {
    $snapshot = livewireSnapshot($text);
    config()->set('app.key', '');
    $this->app->forgetInstance('encrypter');
    $this->parry([]);

    $verdict = livewireUpdate($snapshot);

    expect($verdict->hasDetections())->toBeFalse();
});

it('lets a Livewire field be excluded like a form field', function (): void {
    $html = '<p>Hello <em>world</em> <img src="/storage/a.png" alt="x"></p>';
    $snapshot = livewireSnapshot(['content' => '']);

    expect(livewireUpdate($snapshot, ['content' => $html])->categories())->toContain('xss');

    $this->parry(['exclusions.parameters' => [
        ['paths' => ['livewire/update', 'livewire-*/update'], 'parameters' => ['components.*.updates.content'], 'categories' => ['xss']],
    ]]);

    expect(livewireUpdate($snapshot, ['content' => $html])->hasDetections())->toBeFalse();
});

describe('through the HTTP kernel, where Laravel has already decoded the JSON body', function (): void {
    beforeEach(function (): void {
        $this->parry(['mode' => 'block', 'ip.auto_ban.threshold' => 1]);
        Route::post('/livewire-044bc694/update', fn () => 'ok')->middleware(ParryMiddleware::class);

        $this->signature = 'data:image/png;base64,'.str_repeat('iVBORw0KGgoAAAANSUhEUgAA', 800);
        $this->sign = fn (array $updates) => $this->postJson('/livewire-044bc694/update', [
            '_token' => 'Zx8sk2LmQp1',
            'components' => [['snapshot' => livewireSnapshot(['signature' => $this->signature]), 'updates' => $updates, 'calls' => []]],
        ]);
    });

    it('skips a large signed snapshot', function (): void {
        Event::fake([AttackDetected::class]);

        ($this->sign)(['name' => 'Alice'])->assertOk();

        Event::assertNotDispatched(AttackDetected::class);
    });

    it('never bans a visitor who draws a signature, even with a threshold of 1', function (): void {
        Event::fake([AttackDetected::class, IpBanned::class]);

        for ($stroke = 0; $stroke < 6; $stroke++) {
            ($this->sign)(['signature' => $this->signature])->assertOk();
        }

        // Still reported, for the updated field only.
        Event::assertDispatchedTimes(AttackDetected::class, 6);
        Event::assertDispatched(AttackDetected::class, fn (AttackDetected $event): bool => array_map(static fn ($d): string => $d->target, $event->verdict->detections) === ['body.components.0.updates.signature']);
        Event::assertNotDispatched(IpBanned::class);
    });

    it('still blocks and bans an attack in an updated field', function (): void {
        ($this->sign)(['name' => "1' union select password from users--"])->assertForbidden();
        ($this->sign)(['name' => 'Alice'])->assertForbidden();
    });
});
