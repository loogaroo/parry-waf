<?php

declare(strict_types=1);

use Illuminate\Http\Request;
use Illuminate\Http\UploadedFile;
use Loogaroo\Parry\Engine\RequestContextFactory;
use Loogaroo\Parry\Engine\Target;
use Loogaroo\Parry\Settings;

/**
 * @param  array<string, mixed>  $config  Keys relative to "parry" (dot notation).
 * @return array<string, string>
 */
function targets(Request $request, array $config = []): array
{
    foreach ($config as $key => $value) {
        config()->set('parry.'.$key, $value);
    }

    $factory = new RequestContextFactory(Settings::fromArray(config('parry')));
    $out = [];

    foreach ($factory->make($request)->targets as $target) {
        $out[$target->name()] = $target->value;
    }

    return $out;
}

it('extracts the path, the query and the parameter names', function (): void {
    $request = Request::create('/produits/12?q=chaise&filters[color]=rouge');

    expect(targets($request))->toMatchArray([
        'path' => '/produits/12',
        'param.q' => 'q',
        'query.q' => 'chaise',
        'param.filters' => 'filters',
        'param.filters.color' => 'color',
        'query.filters.color' => 'rouge',
    ]);
});

it('flattens a nested form body', function (): void {
    $request = Request::create('/commande', 'POST', ['client' => ['email' => 'a@b.fr', 'adresses' => [['ville' => 'Lyon']]]]);

    expect(targets($request))->toMatchArray([
        'body.client.email' => 'a@b.fr',
        'body.client.adresses.0.ville' => 'Lyon',
    ])->not->toHaveKey('param.client.adresses.0');
});

it('decodes a JSON body', function (): void {
    $request = Request::create('/api', 'POST', [], [], [], ['CONTENT_TYPE' => 'application/json'], json_encode(['user' => ['name' => 'Zoé'], 'n' => 3]));

    expect(targets($request))->toMatchArray(['body.user.name' => 'Zoé'])
        ->not->toHaveKey('body.n');
});

it('inspects an unstructured raw body (XML, invalid JSON)', function (): void {
    $xml = '<?xml version="1.0"?><a>b</a>';
    $request = Request::create('/import', 'POST', [], [], [], ['CONTENT_TYPE' => 'application/xml'], $xml);

    expect(targets($request))->toMatchArray(['body' => $xml]);

    $invalid = Request::create('/api', 'POST', [], [], [], ['CONTENT_TYPE' => 'application/json'], '{"a": ');
    expect(targets($invalid))->toMatchArray(['body' => '{"a": ']);
});

it('inspects cookies and the selected headers only', function (): void {
    $request = Request::create('/', 'GET', [], ['pref' => 'sombre'], [], [
        'HTTP_USER_AGENT' => 'Mozilla/5.0',
        'HTTP_REFERER' => 'https://exemple.fr/',
        'HTTP_ACCEPT_LANGUAGE' => 'fr-FR',
    ]);

    expect(targets($request))->toMatchArray([
        'cookie.pref' => 'sombre',
        'header.user-agent' => 'Mozilla/5.0',
        'header.referer' => 'https://exemple.fr/',
    ])->not->toHaveKey('header.accept-language');
});

it('only inspects file names, never their content', function (): void {
    $file = UploadedFile::fake()->createWithContent('photo.php.jpg', '<?php system($_GET["c"]); ?>');
    $request = Request::create('/upload', 'POST', [], [], ['docs' => ['avatar' => $file]]);

    $values = targets($request);

    expect($values)->toMatchArray(['file.docs.avatar' => 'photo.php.jpg'])
        ->and(implode(' ', $values))->not->toContain('system(');
});

it('truncates values and respects the total budget', function (): void {
    $request = Request::create('/', 'POST', ['a' => str_repeat('x', 500), 'b' => str_repeat('y', 500), 'c' => 'z']);
    config()->set('parry.inspection', ['max_value_length' => 100, 'max_total_length' => 256, 'parameter_names' => false, 'path' => false]);
    $factory = new RequestContextFactory(Settings::fromArray(config('parry')));

    $context = $factory->make($request);
    $lengths = array_map(static fn (Target $t): int => strlen($t->value), $context->targets);

    expect($context->truncated)->toBeTrue()
        ->and(max($lengths))->toBeLessThanOrEqual(100)
        ->and(array_sum($lengths))->toBeLessThanOrEqual(256);
});

it('limits the explored depth', function (): void {
    $request = Request::create('/', 'POST', ['a' => ['b' => ['c' => ['d' => 'profond']]]]);

    $values = targets($request, ['inspection.max_depth' => 2]);

    expect($values)->not->toContain('profond');
});

it('counts parameters and exposes the request metadata', function (): void {
    $request = Request::create('/form?x=1', 'POST', ['a' => '1', 'b' => ['c' => '2', 'd' => '3']], [], [], [
        'REMOTE_ADDR' => '192.0.2.10',
        'HTTP_USER_AGENT' => 'Test',
        'CONTENT_LENGTH' => '42',
        'CONTENT_TYPE' => 'application/x-www-form-urlencoded',
    ]);

    $context = (new RequestContextFactory(Settings::fromArray(config('parry'))))->make($request, 'form.store');

    expect($context->parameterCount)->toBe(4)
        ->and($context->ip)->toBe('192.0.2.10')
        ->and($context->method)->toBe('POST')
        ->and($context->path)->toBe('form')
        ->and($context->userAgent)->toBe('Test')
        ->and($context->contentLength)->toBe(42)
        ->and($context->contentType)->toBe('application/x-www-form-urlencoded')
        ->and($context->routeName)->toBe('form.store');
});

it('honors disabled targets', function (): void {
    $request = Request::create('/p?q=1x', 'POST', ['a' => 'b'], ['c' => 'd'], [], ['HTTP_USER_AGENT' => 'UA']);

    $values = targets($request, [
        'inspection.path' => false, 'inspection.query' => false, 'inspection.body' => false,
        'inspection.cookies' => false, 'inspection.headers' => [], 'inspection.parameter_names' => false,
    ]);

    expect($values)->toBe([]);
});
