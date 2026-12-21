<?php

declare(strict_types=1);

use Illuminate\Http\Request;
use Illuminate\Http\UploadedFile;
use Loogaroo\Parry\Engine\Action;
use Loogaroo\Parry\Engine\Firewall;
use Loogaroo\Parry\Engine\RuleSet;
use Loogaroo\Parry\Engine\Verdict;

beforeEach(function (): void {
    $this->parry(['mode' => 'block']);
});

function inspect(Request $request): Verdict
{
    return app(Firewall::class)->inspect($request);
}

$browser = ['HTTP_USER_AGENT' => 'Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0'];

it('reports a disallowed HTTP method', function () use ($browser): void {
    expect(inspect(Request::create('/', 'TRACE', [], [], [], $browser))->ruleIds())->toBe(['PROTO-001'])
        ->and(inspect(Request::create('/', 'PATCH', [], [], [], $browser))->hasDetections())->toBeFalse();
});

it('reports an oversized request body', function () use ($browser): void {
    $this->parry(['protocol.max_body_size' => 1000]);

    $verdict = inspect(Request::create('/upload', 'POST', [], [], [], $browser + ['CONTENT_LENGTH' => '5000', 'CONTENT_TYPE' => 'application/octet-stream']));

    expect($verdict->ruleIds())->toBe(['PROTO-002'])
        ->and($verdict->action)->toBe(Action::Block);
});

it('reports an excessive number of parameters', function () use ($browser): void {
    $this->parry(['protocol.max_parameters' => 10]);

    $params = array_combine(array_map(static fn (int $i): string => "p{$i}", range(1, 11)), array_fill(0, 11, 'x'));

    expect(inspect(Request::create('/', 'POST', $params, [], [], $browser))->ruleIds())->toBe(['PROTO-003']);
});

it('reports a multipart without boundary and an exotic charset', function () use ($browser): void {
    expect(inspect(Request::create('/', 'POST', ['a' => 'b'], [], [], $browser + ['CONTENT_TYPE' => 'multipart/form-data']))->ruleIds())->toBe(['PROTO-004'])
        ->and(inspect(Request::create('/', 'POST', ['a' => 'b'], [], [], $browser + ['CONTENT_TYPE' => 'application/x-www-form-urlencoded; charset=ibm037']))->ruleIds())->toBe(['PROTO-005'])
        ->and(inspect(Request::create('/', 'POST', ['a' => 'b'], [], [], $browser + ['CONTENT_TYPE' => 'application/json; charset=UTF-8']))->hasDetections())->toBeFalse()
        ->and(inspect(Request::create('/', 'POST', ['a' => 'b'], [], [], $browser + ['CONTENT_TYPE' => 'multipart/form-data; boundary=----abc']))->hasDetections())->toBeFalse();
});

it('reports a control character in the path', function () use ($browser): void {
    expect(inspect(Request::create('/page%00.php', 'GET', [], [], [], $browser))->ruleIds())->toContain('PROTO-006');
});

it('applies level 2 rules only from that level', function () use ($browser): void {
    $curl = Request::create('/', 'GET', [], [], [], ['HTTP_USER_AGENT' => 'curl/8.7.1']);
    $noUa = Request::create('/', 'GET', [], [], [], ['HTTP_USER_AGENT' => '']);
    $traversal = Request::create('/', 'POST', ['f' => '../images/logo.png'], [], [], $browser);

    expect(inspect($curl)->hasDetections())->toBeFalse()
        ->and(inspect($noUa)->hasDetections())->toBeFalse()
        ->and(inspect($traversal)->hasDetections())->toBeFalse();

    $this->parry(['paranoia_level' => 2]);

    expect(inspect($curl)->ruleIds())->toBe(['SCAN-005'])
        ->and(inspect($noUa)->ruleIds())->toBe(['PROTO-008'])
        ->and(inspect($traversal)->ruleIds())->toBe(['LFI-005']);
});

it('inspects uploaded file names', function () use ($browser): void {
    // Symfony keeps only the base name ("../" is already neutralized): we test a crafted name.
    $file = UploadedFile::fake()->create('<svg onload=alert(1)>.png', 1);

    $verdict = inspect(Request::create('/upload', 'POST', [], [], ['doc' => $file], $browser));

    expect($verdict->ruleIds())->toBe(['XSS-002'])
        ->and($verdict->detections[0]->target)->toBe('file.doc');
});

it('inspects parameter names', function () use ($browser): void {
    $verdict = inspect(Request::create('/', 'POST', ["x' or '1'='1" => 'a'], [], [], $browser));

    expect($verdict->detections[0]->target)->toStartWith('param.');
});

it('keeps the strongest signature even when a weaker one matches further left', function () use ($browser): void {
    $verdict = inspect(Request::create('/', 'POST', ['q' => '"><script>alert(1)</script>'], [], [], $browser));

    expect($verdict->ruleIds())->toBe(['XSS-001']);
});

it('raises no PCRE error and stays fast on pathological inputs', function (string $input) use ($browser): void {
    $start = hrtime(true);
    $verdict = inspect(Request::create('/', 'POST', ['q' => $input], [], [], $browser));
    $elapsedMs = (hrtime(true) - $start) / 1e6;

    expect($verdict->errors)->toBe([])
        ->and($elapsedMs)->toBeLessThan(50.0);
})->with([
    'guillemets' => [str_repeat("' ", 4000)],
    'repeated or' => [str_repeat("'or ", 2000)],
    'balises ouvertes' => [str_repeat('<a ', 2700)],
    'traversals' => [str_repeat('../', 2700)],
    'accolades' => [str_repeat('{{', 4000)],
    'points-virgules' => [str_repeat('; ', 4000)],
    'line breaks' => [str_repeat("\r\n", 4000)],
    'url' => ['http://'.str_repeat('a.', 4000)],
    'serialized' => [str_repeat('O:1:"', 1600)],
    'pourcentages' => [str_repeat('%25', 2700)],
]);

it('evaluates every signature (all levels) without PCRE error on pathological inputs', function (): void {
    $this->parry(['paranoia_level' => 4]);

    $inputs = [
        str_repeat("' ", 4000), str_repeat("'or ", 2000), str_repeat('<a ', 2700), str_repeat('../', 2700),
        str_repeat('{{', 4000), str_repeat('; ', 4000), str_repeat("\r\n", 4000), 'http://'.str_repeat('a.', 4000),
        str_repeat('O:1:"', 1600), str_repeat('%25', 2700), str_repeat('<!entity x "', 700), str_repeat('a', 8192),
        str_repeat('/.', 4000), str_repeat('$(', 4000), str_repeat('union ', 1300), str_repeat("\n", 8000),
        str_repeat('<x style=', 900), str_repeat('select a, ', 800), str_repeat('1 or 1', 1300),
    ];

    $previous = ini_set('pcre.backtrack_limit', '100000');

    try {
        foreach (app(RuleSet::class)->compiled() as $compiled) {
            foreach ($inputs as $i => $input) {
                $start = hrtime(true);
                $compiled->matchAll($input);
                $elapsedMs = (hrtime(true) - $start) / 1e6;

                expect($elapsedMs)->toBeLessThan(100.0, $compiled->rule->category()->value." / input #{$i}");
            }
        }
    } finally {
        ini_set('pcre.backtrack_limit', (string) $previous);
    }
});
