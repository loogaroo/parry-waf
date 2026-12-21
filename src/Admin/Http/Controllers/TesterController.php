<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Admin\Http\Controllers;

use Illuminate\Contracts\View\Factory as ViewFactory;
use Illuminate\Contracts\View\View;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Loogaroo\Parry\Engine\PayloadTester;
use Loogaroo\Parry\Engine\TargetSource;
use Loogaroo\Parry\Settings;
use Loogaroo\Parry\Support\ParryCache;

/**
 * Payload tester: which rules match a value, with which score, without
 * logging or counting anything.
 */
final class TesterController extends AdminController
{
    private const TARGETS = [
        'query' => ['Query parameter', TargetSource::Query],
        'body' => ['Corps (formulaire / JSON)', TargetSource::Body],
        'header' => ['Header', TargetSource::Header],
        'cookie' => ['Cookie', TargetSource::Cookie],
        'path' => ['Chemin', TargetSource::Path],
    ];

    private const PRESETS = [
        ['label' => 'Encoded SQLi', 'target' => 'query', 'payload' => '1%27%20UNION%2F**%2FSELECT%20password%20FROM%20users--%20-'],
        ['label' => 'Legitimate text', 'target' => 'body', 'payload' => "Hello, today the team's shortlist is ready; please reply before Friday."],
        ['label' => 'Obfuscated XSS', 'target' => 'body', 'payload' => '&lt;img src=x on&#101;rror=&#97;lert(1)&gt;'],
        ['label' => 'Double-encoded traversal', 'target' => 'query', 'payload' => '..%252f..%252f..%252fetc%252fpasswd'],
    ];

    public function __construct(
        Settings $settings,
        ViewFactory $views,
        ParryCache $cache,
        private readonly PayloadTester $tester,
    ) {
        parent::__construct($settings, $views, $cache);
    }

    public function index(): View
    {
        $presets = array_map(fn (array $p): array => $p + $this->result($p['payload'], $p['target'], $this->settings->paranoiaLevel), self::PRESETS);

        return $this->page('parry::admin.tester', 'tester', 'Payload tester', [
            'presets' => $presets,
            'result' => $presets[0],
            'input' => ['payload' => $presets[0]['payload'], 'target' => $presets[0]['target'], 'paranoia' => $this->settings->paranoiaLevel],
            'selectedPreset' => 0,
            'targets' => array_map(static fn (array $t): string => $t[0], self::TARGETS),
        ]);
    }

    public function run(Request $request): JsonResponse|View
    {
        $payload = (string) $request->input('payload', '');
        $target = (string) $request->input('target', 'query');
        $target = isset(self::TARGETS[$target]) ? $target : 'query';
        $paranoia = min(4, max(1, (int) $request->input('paranoia', (string) $this->settings->paranoiaLevel)));

        $result = $this->result($payload, $target, $paranoia);

        if ($request->expectsJson()) {
            return new JsonResponse($result);
        }

        $presets = array_map(fn (array $p): array => $p + $this->result($p['payload'], $p['target'], $this->settings->paranoiaLevel), self::PRESETS);

        return $this->page('parry::admin.tester', 'tester', 'Payload tester', [
            'presets' => $presets,
            'result' => $result,
            'input' => ['payload' => $payload, 'target' => $target, 'paranoia' => $paranoia],
            'selectedPreset' => null,
            'targets' => array_map(static fn (array $t): string => $t[0], self::TARGETS),
        ]);
    }

    /**
     * Result in the format expected by the interface (parry.js).
     *
     * @return array{verdict: string, title: string, score: string, threshold: int, paranoia: int, steps: list<array{label: string, value: string}>, matches: list<array{rule: string, name: string, score: string, fragment: string}>}
     */
    private function result(string $payload, string $target, int $paranoia): array
    {
        $analysis = $this->tester->analyze($payload, self::TARGETS[$target][1], $paranoia);

        $steps = [];
        foreach ($analysis['steps'] as $i => $step) {
            $steps[] = ['label' => ($i + 1).'. '.$step['label'], 'value' => $step['value']];
        }

        return [
            'verdict' => $analysis['blocked'] ? 'blocked' : 'allowed',
            'title' => $analysis['blocked'] ? ($analysis['critical'] ? 'Would be blocked (critical rule)' : 'Would be blocked') : ($analysis['detections'] === [] ? 'Allowed' : 'Allowed (logged)'),
            'score' => (string) $analysis['score'],
            'threshold' => $analysis['threshold'],
            'paranoia' => $analysis['paranoia'],
            'steps' => $steps === [] ? [['label' => 'No transformation', 'value' => $analysis['normalized']]] : $steps,
            'matches' => array_map(static fn (array $d): array => [
                'rule' => $d['rule'],
                'name' => trim($d['category']->label().($d['description'] !== '' ? ' — '.$d['description'] : '')),
                'score' => '+'.$d['score'],
                'fragment' => $d['excerpt'],
            ], $analysis['detections']),
        ];
    }
}
