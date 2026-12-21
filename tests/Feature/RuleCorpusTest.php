<?php

declare(strict_types=1);

use Illuminate\Http\Request;
use Illuminate\Http\UploadedFile;
use Loogaroo\Parry\Engine\Action;
use Loogaroo\Parry\Engine\CompiledRule;
use Loogaroo\Parry\Engine\Firewall;
use Loogaroo\Parry\Engine\RuleSet;
use Loogaroo\Parry\Engine\Verdict;

/**
 * Builds a request carrying the payload according to its delivery mode.
 *
 * @param  array{payload: string, via?: string}  $case
 */
function corpusRequest(array $case): Request
{
    $payload = $case['payload'];
    $via = $case['via'] ?? 'body';
    $ua = ['HTTP_USER_AGENT' => 'Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0'];

    return match (true) {
        $via === 'body' => Request::create('/contact', 'POST', ['q' => $payload], [], [], $ua),
        $via === 'query' => Request::create('/recherche?'.$payload, 'GET', [], [], [], $ua),
        $via === 'path' => Request::create($payload, 'GET', [], [], [], $ua),
        $via === 'ua' => Request::create('/', 'GET', [], [], [], ['HTTP_USER_AGENT' => $payload]),
        $via === 'json' => Request::create('/api/commandes', 'POST', [], [], [], $ua + ['CONTENT_TYPE' => 'application/json'], $payload),
        $via === 'raw' => Request::create('/import', 'POST', [], [], [], $ua + ['CONTENT_TYPE' => 'application/xml'], $payload),
        $via === 'file' => Request::create('/documents', 'POST', [], [], ['file' => UploadedFile::fake()->create($payload, 1)], $ua),
        str_starts_with($via, 'header:') => Request::create('/', 'GET', [], [], [], $ua + ['HTTP_'.strtoupper(str_replace('-', '_', substr($via, 7))) => $payload]),
        default => throw new InvalidArgumentException("Unknown via [{$via}]"),
    };
}

function describeVerdict(Verdict $verdict): string
{
    $parts = array_map(static fn ($d) => "{$d->ruleId}({$d->score}) {$d->target}: {$d->excerpt}", $verdict->detections);

    return "{$verdict->action->value}, score {$verdict->score} [".implode(' | ', $parts).']';
}

/**
 * @return array<string, array{0: string, 1: array{payload: string, via?: string, expect?: string}}>
 */
function attackCases(): array
{
    $cases = [];
    foreach (require __DIR__.'/../Fixtures/attacks.php' as $category => $entries) {
        foreach ($entries as $i => $entry) {
            $entry = is_string($entry) ? ['payload' => $entry] : $entry;
            $cases[sprintf('%s #%02d', $category, $i + 1)] = [$category, $entry];
        }
    }

    return $cases;
}

/**
 * @return array<string, array{0: array{payload: string, via?: string}}>
 */
function legitimateCases(): array
{
    $cases = [];
    foreach (require __DIR__.'/../Fixtures/legitimate.php' as $i => $entry) {
        $entry = is_string($entry) ? ['payload' => $entry] : $entry;
        $cases[sprintf('legitimate #%03d', $i + 1)] = [$entry];
    }

    return $cases;
}

beforeEach(function (): void {
    $this->parry(['mode' => 'block', 'paranoia_level' => 1]);
});

it('detects every attack payload at level 1', function (string $category, array $case): void {
    $verdict = app(Firewall::class)->inspect(corpusRequest($case));
    $message = $case['payload'].' → '.describeVerdict($verdict);

    if (($case['expect'] ?? 'block') === 'block') {
        expect($verdict->action)->toBe(Action::Block, $message);
    } else {
        expect($verdict->hasDetections())->toBeTrue($message);
    }

    // No early exit (unreachable threshold): the expected category must appear
    // among the detections, even if another category blocked first.
    $this->parry(['block_threshold' => 10_000]);
    $all = app(Firewall::class)->inspect(corpusRequest($case));

    expect(in_array($category, $all->categories(), true))->toBeTrue($case['payload'].' → '.describeVerdict($all));
})->with(attackCases());

it('produces no detection on legitimate cases at level 1', function (array $case): void {
    $verdict = app(Firewall::class)->inspect(corpusRequest($case));

    expect($verdict->hasDetections())->toBeFalse($case['payload'].' → '.describeVerdict($verdict));
})->with(legitimateCases());

it('covers at least 15 payloads per category and 50 legitimate cases', function (): void {
    foreach (require __DIR__.'/../Fixtures/attacks.php' as $category => $entries) {
        expect(count($entries))->toBeGreaterThanOrEqual(15, "Category {$category}");
    }

    expect(count(require __DIR__.'/../Fixtures/legitimate.php'))->toBeGreaterThanOrEqual(50);
});

it('allows simple rich-editor HTML on an excluded field', function (): void {
    $this->parry(['exclusions.parameters' => [
        ['paths' => ['posts/*'], 'parameters' => ['content'], 'categories' => ['xss']],
    ]]);

    $html = '<p>Bonjour <strong>l\'équipe</strong>,</p><ul><li>Point 1</li></ul><p><a href="https://exemple.fr" target="_blank">lien</a> <img src="/storage/photo.jpg" alt="Photo"></p>';

    $verdict = app(Firewall::class)->inspect(Request::create('/posts/12', 'PUT', ['title' => 'Nouvelles', 'content' => $html]));

    expect($verdict->hasDetections())->toBeFalse(describeVerdict($verdict));
});

it('compiles each signature individually, without delimiter in the patterns', function (): void {
    foreach (app(RuleSet::class)->catalog() as $entry) {
        $signature = $entry['signature'];
        if ($signature->pattern === '') {
            continue;
        }

        expect(str_contains($signature->pattern, CompiledRule::DELIMITER))->toBeFalse($signature->id)
            ->and(@preg_match(CompiledRule::wrap($signature->pattern), ''))->not->toBeFalse($signature->id);
    }
});

it('uses stable and unique rule identifiers', function (): void {
    $ids = array_map(static fn ($e) => $e['signature']->id, app(RuleSet::class)->catalog());

    expect($ids)->toHaveCount(count(array_unique($ids)));

    foreach ($ids as $id) {
        expect($id)->toMatch('/^[A-Z]+-\d{3}$/');
    }
});
