<?php

declare(strict_types=1);

use Loogaroo\Parry\Engine\Exclusions;
use Loogaroo\Parry\Engine\Target;
use Loogaroo\Parry\Engine\TargetSource;
use Loogaroo\Parry\Settings;

/**
 * @param  array<string, mixed>  $config  Keys relative to "parry" (dot notation).
 */
function exclusions(array $config = []): Exclusions
{
    foreach ($config as $key => $value) {
        config()->set('parry.'.$key, $value);
    }

    return new Exclusions(Settings::fromArray(config('parry')));
}

it('excludes the configured paths and the admin', function (): void {
    $exclusions = exclusions(['exclusions.paths' => ['stripe/webhook', 'api/internal/*']]);

    expect($exclusions->excludesPath('stripe/webhook'))->toBeTrue()
        ->and($exclusions->excludesPath('api/internal/sync'))->toBeTrue()
        ->and($exclusions->excludesPath('parry'))->toBeTrue()
        ->and($exclusions->excludesPath('parry/incidents'))->toBeTrue()
        ->and($exclusions->excludesPath('parrying'))->toBeFalse()
        ->and($exclusions->excludesPath('stripe'))->toBeFalse();
});

it('does not exclude the admin when it is disabled', function (): void {
    expect(exclusions(['admin.enabled' => false])->excludesPath('parry'))->toBeFalse();
});

it('recognizes static files', function (): void {
    $exclusions = exclusions();

    expect($exclusions->isStaticAsset('build/app.CSS'))->toBeTrue()
        ->and($exclusions->isStaticAsset('img/logo.png'))->toBeTrue()
        ->and($exclusions->isStaticAsset('download.php'))->toBeFalse()
        ->and($exclusions->isStaticAsset('v1.2/users'))->toBeFalse()
        ->and($exclusions->isStaticAsset('/'))->toBeFalse();
});

it('excludes named routes', function (): void {
    expect(exclusions()->needsRouteName())->toBeFalse();

    $exclusions = exclusions(['exclusions.routes' => ['cashier.webhook']]);

    expect($exclusions->needsRouteName())->toBeTrue()
        ->and($exclusions->excludesRoute('cashier.webhook'))->toBeTrue()
        ->and($exclusions->excludesRoute('home'))->toBeFalse()
        ->and($exclusions->excludesRoute(null))->toBeFalse();
});

it('applies parameter exclusions by path, category and rule', function (): void {
    $exclusions = exclusions(['exclusions.parameters' => [
        ['paths' => ['posts/*'], 'parameters' => ['content', 'blocks.*.html'], 'categories' => ['xss']],
        ['parameters' => ['search'], 'rules' => ['sqli-001']],
        ['routes' => ['import'], 'parameters' => ['header.user-agent']],
    ]]);

    $content = new Target(TargetSource::Body, 'content', 'x');
    $block = new Target(TargetSource::Body, 'blocks.3.html', 'x');
    $search = new Target(TargetSource::Query, 'search', 'x');
    $ua = new Target(TargetSource::Header, 'user-agent', 'x');

    $posts = $exclusions->forRequest('posts/12', null);
    expect($posts->for($content))->toBe(['all' => false, 'categories' => ['xss' => true], 'rules' => []])
        ->and($posts->for($block))->not->toBeNull()
        ->and($posts->for($search))->toBe(['all' => false, 'categories' => [], 'rules' => ['SQLI-001' => true]])
        ->and($posts->for($ua))->toBeNull();

    $home = $exclusions->forRequest('home', null);
    expect($home->for($content))->toBeNull()
        ->and($home->for($search))->not->toBeNull();

    $import = $exclusions->forRequest('import/csv', 'import');
    expect($import->for($ua))->toBe(['all' => true, 'categories' => [], 'rules' => []]);
});
