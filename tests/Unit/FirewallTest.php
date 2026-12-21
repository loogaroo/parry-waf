<?php

declare(strict_types=1);

use Illuminate\Http\Request;
use Loogaroo\Parry\Engine\Action;
use Loogaroo\Parry\Engine\Firewall;
use Loogaroo\Parry\Engine\RuleSet;
use Loogaroo\Parry\Engine\TargetSource;
use Loogaroo\Parry\Rules\Contracts\Rule;
use Loogaroo\Parry\Settings;
use Loogaroo\Parry\Support\Ulid;
use Loogaroo\Parry\Tests\Fixtures\Rules\FakeCrlfRule;
use Loogaroo\Parry\Tests\Fixtures\Rules\FakeRequestRule;
use Loogaroo\Parry\Tests\Fixtures\Rules\FakeSqlRule;
use Loogaroo\Parry\Tests\Fixtures\Rules\FakeXssRule;
use Loogaroo\Parry\Tests\Fixtures\Rules\RedosRule;
use Loogaroo\Parry\Tests\Fixtures\Rules\UngatedRule;

beforeEach(function (): void {
    $this->parry(['mode' => 'block'])
        ->withRules([FakeRequestRule::class, FakeSqlRule::class, FakeXssRule::class, FakeCrlfRule::class]);
});

function firewall(): Firewall
{
    return app(Firewall::class);
}

it('lets a clean request through without an incident verdict', function (): void {
    $verdict = firewall()->inspect(Request::create('/recherche?q=chaise+en+bois&email=zoe@exemple.fr'));

    expect($verdict->action)->toBe(Action::Allow)
        ->and($verdict->hasDetections())->toBeFalse()
        ->and($verdict->incidentId)->toBeNull();
});

it('blocks as soon as the score reaches the threshold', function (): void {
    $verdict = firewall()->inspect(Request::create('/?q='.urlencode('1 UNION/**/SELECT password')));

    expect($verdict->action)->toBe(Action::Block)
        ->and($verdict->score)->toBe(5)
        ->and($verdict->ruleIds())->toBe(['TEST-001'])
        ->and($verdict->categories())->toBe(['sqli'])
        ->and($verdict->detections[0]->target)->toBe('query.q')
        ->and($verdict->detections[0]->excerpt)->toBe('union select')
        ->and(Ulid::isValid((string) $verdict->incidentId))->toBeTrue();
});

it('logs without blocking below the threshold', function (): void {
    $verdict = firewall()->inspect(Request::create('/?q='.urlencode("' or 1=1")));

    expect($verdict->action)->toBe(Action::Log)
        ->and($verdict->score)->toBe(3)
        ->and($verdict->incidentId)->not->toBeNull();
});

it('adds up the scores of several targets', function (): void {
    $verdict = firewall()->inspect(Request::create('/?a='.urlencode("' or 1=1").'&b='.urlencode('<script>')));

    expect($verdict->action)->toBe(Action::Block)
        ->and($verdict->score)->toBe(6)
        ->and($verdict->ruleIds())->toBe(['TEST-003', 'TEST-XSS']);
});

it('blocks immediately on a critical rule', function (): void {
    $verdict = firewall()->inspect(Request::create('/?u='.urlencode('JavaScript:alert(1)')));

    expect($verdict->action)->toBe(Action::Block)
        ->and($verdict->score)->toBe(1)
        ->and($verdict->detections[0]->critical)->toBeTrue();
});

it('stops as soon as the threshold is reached (early exit)', function (): void {
    $verdict = firewall()->inspect(Request::create('/?a='.urlencode('union select 1').'&b='.urlencode('<script>')));

    expect($verdict->detections)->toHaveCount(1);
});

it('never blocks in detect mode', function (): void {
    $this->parry(['mode' => 'detect']);

    $verdict = firewall()->inspect(Request::create('/?q='.urlencode('union select 1')));

    expect($verdict->action)->toBe(Action::Log)
        ->and($verdict->score)->toBe(5);
});

it('honors the configured threshold', function (): void {
    $this->parry(['block_threshold' => 10]);

    expect(firewall()->inspect(Request::create('/?q='.urlencode('union select 1')))->action)->toBe(Action::Log);
});

it('filters signatures by paranoia level', function (): void {
    $request = Request::create('/?q='.urlencode('sleep(5)'));

    expect(firewall()->inspect($request)->hasDetections())->toBeFalse();

    $this->parry(['paranoia_level' => 2]);

    expect(firewall()->inspect($request)->ruleIds())->toBe(['TEST-002']);
});

it('ignores disabled rules', function (): void {
    $this->parry(['rules.disabled' => ['test-001']]);

    expect(firewall()->inspect(Request::create('/?q='.urlencode('union select 1')))->hasDetections())->toBeFalse();
});

it('evaluates request rules', function (): void {
    $verdict = firewall()->inspect(Request::create('/', 'TRACE'));

    expect($verdict->action)->toBe(Action::Block)
        ->and($verdict->ruleIds())->toBe(['TEST-PROTO']);
});

it('applies "decoded" rules to the raw decoded value (CRLF)', function (): void {
    $verdict = firewall()->inspect(Request::create('/?next='.urlencode("/\r\nSet-Cookie: x=1")));

    expect($verdict->ruleIds())->toBe(['TEST-CRLF']);
});

it('excludes a category for a parameter on a given path', function (): void {
    $this->parry(['exclusions.parameters' => [
        ['paths' => ['posts/*'], 'parameters' => ['content'], 'categories' => ['xss']],
    ]]);

    $payload = ['content' => '<script>alert(1)</script>'];

    expect(firewall()->inspect(Request::create('/posts/1', 'POST', $payload))->hasDetections())->toBeFalse()
        ->and(firewall()->inspect(Request::create('/comments', 'POST', $payload))->hasDetections())->toBeTrue()
        ->and(firewall()->inspect(Request::create('/posts/1', 'POST', ['content' => 'union select 1']))->hasDetections())->toBeTrue();
});

it('excludes a specific rule and evaluates the other signatures of the category', function (): void {
    $this->parry(['exclusions.parameters' => [
        ['parameters' => ['q'], 'rules' => ['TEST-001']],
    ]]);

    expect(firewall()->inspect(Request::create('/?q='.urlencode('union select 1')))->hasDetections())->toBeFalse()
        ->and(firewall()->inspect(Request::create('/?q='.urlencode("union select ' or 1=1")))->ruleIds())->toBe(['TEST-003']);
});

it('excludes all rules for a parameter', function (): void {
    $this->parry(['exclusions.parameters' => [['parameters' => ['html']]]]);

    expect(firewall()->inspect(Request::create('/', 'POST', ['html' => '<script> union select']))->hasDetections())->toBeFalse();
});

it('excludes named routes', function (): void {
    $this->parry(['exclusions.routes' => ['webhook']]);
    app('router')->post('hooks/{provider}', fn () => 'ok')->name('webhook');

    expect(firewall()->inspect(Request::create('/hooks/stripe', 'POST', ['p' => '<script>']))->hasDetections())->toBeFalse()
        ->and(firewall()->inspect(Request::create('/other', 'POST', ['p' => '<script>']))->hasDetections())->toBeTrue();
});

it('skips "safe" values without normalizing them', function (): void {
    $verdict = firewall()->inspect(Request::create('/', 'POST', ['email' => 'zoe.martin@exemple.fr', 'id' => '01JDZ8K3Q7', 'n' => '12.50']));

    expect($verdict->hasDetections())->toBeFalse();
});

it('fails open on a PCRE error (ReDoS) and reports it', function (): void {
    $this->withRules([RedosRule::class]);

    $verdict = firewall()->inspect(Request::create('/', 'POST', ['v' => str_repeat('a', 40).'!']));

    expect($verdict->action)->toBe(Action::Allow)
        ->and($verdict->errors)->toHaveCount(1)
        ->and($verdict->errors[0])->toContain('PCRE error');
});

it('blocks on a PCRE error when failing closed', function (): void {
    $this->parry(['pcre_fail_open' => false])->withRules([RedosRule::class]);

    $verdict = firewall()->inspect(Request::create('/', 'POST', ['v' => str_repeat('a', 40).'!']));

    expect($verdict->action)->toBe(Action::Block)
        ->and($verdict->ruleIds())->toBe(['PARRY-PCRE']);
});

it('restores the PCRE backtracking limit after inspection', function (): void {
    $before = ini_get('pcre.backtrack_limit');

    firewall()->inspect(Request::create('/?q=%3Cscript'));

    expect(ini_get('pcre.backtrack_limit'))->toBe($before);
});

it('tests a payload against every signature without early exit', function (): void {
    $detections = firewall()->test("union select ' or 1=1 <script>");

    expect(array_map(static fn ($d) => $d->ruleId, $detections))->toBe(['TEST-001', 'TEST-003', 'TEST-XSS']);
});

it('tests a payload for a given source', function (): void {
    expect(firewall()->test("x\r\nLocation: y", TargetSource::Header, 'referer')[0]->target)->toBe('header.referer');
});

it('rejects duplicate rule identifiers', function (): void {
    $this->withRules([FakeSqlRule::class, FakeSqlRule::class]);

    app(RuleSet::class);
})->throws(LogicException::class, 'Duplicate Parry rule id [TEST-001]');

it('rejects an invalid rule class', function (): void {
    $this->app->forgetInstance(RuleSet::class);
    $this->app->singleton(RuleSet::class, fn ($app) => RuleSet::make($app->make(Settings::class), fn ($c) => $app->make($c)));
    $this->parry(['rules.custom' => [stdClass::class]]);

    app(RuleSet::class);
})->throws(InvalidArgumentException::class);

it('exposes the signature catalog', function (): void {
    $catalog = app(RuleSet::class)->catalog();
    $ids = array_column(array_map(static fn ($e) => ['id' => $e['signature']->id, 'enabled' => $e['enabled']], $catalog), 'enabled', 'id');

    expect($ids)->toMatchArray(['TEST-001' => true, 'TEST-002' => false, 'TEST-PROTO' => true])
        ->and(app(RuleSet::class)->compiled()[0]->rule)->toBeInstanceOf(Rule::class);
});

it('loads custom rules on top of the default rules', function (): void {
    $this->app->singleton(RuleSet::class, fn ($app) => RuleSet::make($app->make(Settings::class), fn ($c) => $app->make($c)));
    $this->parry(['rules.custom' => [FakeSqlRule::class]]);

    $ids = array_map(static fn ($e) => $e['signature']->id, app(RuleSet::class)->catalog());

    expect($ids)->toContain('TEST-001')->toContain('SQLI-001');
});

it('always evaluates a rule without a prefilter, even combined with prefiltered rules', function (): void {
    $this->withRules([FakeSqlRule::class, UngatedRule::class]);

    expect(app(RuleSet::class)->gate(TargetSource::Body, false))->toBeNull()
        ->and(app(RuleSet::class)->gate(TargetSource::Header, false))->toBeFalse()
        ->and(firewall()->inspect(Request::create('/', 'POST', ['q' => 'bonjour zorglub']))->ruleIds())->toBe(['TEST-UNGATED']);
});

it('discards in one call the values that open no gate', function (): void {
    expect(app(RuleSet::class)->gate(TargetSource::Body, false))->toBeString();

    $verdict = firewall()->inspect(Request::create('/', 'POST', ['q' => 'Responsable des achats, Paris']));

    expect($verdict->hasDetections())->toBeFalse();
});
