<?php

declare(strict_types=1);

use Loogaroo\Parry\Admin\Support\RuleGuide;
use Loogaroo\Parry\Engine\Category;
use Loogaroo\Parry\Engine\Firewall;
use Loogaroo\Parry\Engine\RuleSet;
use Loogaroo\Parry\Rules\Signature;
use Loogaroo\Parry\Settings;

it('documents every shipped rule, and nothing else', function (): void {
    $ids = array_map(static fn (array $e): string => $e['signature']->id, app(RuleSet::class)->catalog());
    $documented = array_keys((new ReflectionClassConstant(RuleGuide::class, 'RULES'))->getValue());

    expect(array_diff($ids, $documented))->toBe([])
        ->and(array_diff($documented, $ids))->toBe([]);
});

it('gives examples that really trigger their rule', function (): void {
    $this->parry(['paranoia_level' => 4]);
    $rules = app(RuleSet::class);
    $missed = [];

    foreach ($rules->compiled() as $compiled) {
        foreach ($compiled->rule->signatures() as $signature) {
            $example = RuleGuide::explain($signature, $compiled->rule->category(), true, app(Settings::class))['example'];
            $hits = app(Firewall::class)->test($example, $compiled->rule->sources()[0]);

            if (! in_array($signature->id, array_column($hits, 'ruleId'), true)) {
                $missed[] = $signature->id.': '.$example;
            }
        }
    }

    expect($missed)->toBe([]);
});

it('describes the effect of a rule with the current settings', function (): void {
    $effect = static fn (Signature $s, bool $enabled = true): string => RuleGuide::explain($s, Category::Xss, $enabled, app(Settings::class))['effect'];

    $this->parry(['mode' => 'block', 'rules.disabled' => ['OFF-001']]);
    expect($effect(new Signature('A-001', 'a', 5)))->toContain('is blocked')
        ->and($effect(new Signature('A-001', 'a', 2)))->toContain('Score 2 out of 5')
        ->and($effect(new Signature('A-001', 'a', 2, critical: true)))->toContain('Critical rule')
        ->and($effect(new Signature('A-001', 'a', 2, paranoia: 3), false))->toContain('paranoia level 3')
        ->and($effect(new Signature('OFF-001', 'a', 5), false))->toContain('disabled');

    $this->parry(['mode' => 'detect']);
    expect($effect(new Signature('A-001', 'a', 5)))->toContain('only logged');
});

it('falls back to the description for a custom rule', function (): void {
    $guide = RuleGuide::explain(new Signature('APP-001', 'a', 5, description: 'Legacy API debug mode'), Category::ProtocolAnomaly, true, app(Settings::class));

    expect($guide['detects'])->toBe('Legacy API debug mode')
        ->and($guide['example'])->toBe('');
});

it('opens the explanation from the configuration page', function (): void {
    expect($this->get('/parry/config')->assertOk()->assertSee('config?rule=XSS-001', false)->getContent())
        ->toMatch('/<dialog (?![^>]* open)[^>]*>/')
        ->not->toContain('<script>alert(document.cookie)');

    expect($this->get('/parry/config?rule=XSS-001')->assertOk()->assertSee('<script>alert(document.cookie)</script>')->getContent())
        ->toMatch('/<dialog [^>]* open\s*>/')
        ->not->toContain('<script>alert(document.cookie)');

    expect($this->get('/parry/config?rule=NOPE')->assertOk()->getContent())->toMatch('/<dialog (?![^>]* open)[^>]*>/');
});
