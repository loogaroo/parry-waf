<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Admin\Support;

use Loogaroo\Parry\Engine\Category;
use Loogaroo\Parry\Engine\RuleSet;

/**
 * Formats a logged event (recent incident) for the admin. Values stay
 * plain text: escaping is done by Blade and by textContent on the
 * JavaScript side.
 */
final class IncidentPresenter
{
    /** Logged action → [display type, label, badge class]. */
    private const KINDS = [
        'blocked' => ['blocked', 'Blocked', 'badge--blocked'],
        'detected' => ['detected', 'Logged', 'badge--logged'],
        'banned' => ['banned', 'IP banned', 'badge--banned'],
        'rate_limited' => ['rate', 'Rate limited', 'badge--rate'],
        'error' => ['error', 'Error', 'badge--error'],
    ];

    public function __construct(
        private readonly RuleSet $rules,
    ) {}

    /**
     * @param  array<string, mixed>  $event
     * @return array{id: string, short: string, date: string, time: string, ip: string, method: string, uri: string, route: string, ua: string, user: string, score: string, threshold: string, kind: string, label: string, badge: string, rules: string, ruleIds: list<string>, summary: string, matches: list<array{rule: string, cat: string, score: string, target: string, excerpt: string}>}
     */
    public function present(array $event): array
    {
        $action = self::string($event['action'] ?? 'detected');
        [$kind, $label, $badge] = self::KINDS[$action] ?? self::KINDS['detected'];

        $matches = [];
        foreach (\is_array($event['matches'] ?? null) ? $event['matches'] : [] as $match) {
            if (! \is_array($match)) {
                continue;
            }
            $rule = self::string($match['rule'] ?? '');
            $category = Category::tryFrom(self::string($match['category'] ?? ''));
            $description = $this->rules->describe($rule);
            $matches[] = [
                'rule' => $rule,
                'cat' => trim(($category?->label() ?? '').($description !== '' ? ' — '.$description : ''), ' —'),
                'score' => '+'.self::string($match['score'] ?? '0'),
                'target' => self::string($match['target'] ?? ''),
                'excerpt' => self::string($match['excerpt'] ?? ''),
            ];
        }

        $ban = \is_array($event['ban'] ?? null) ? $event['ban'] : [];
        $ruleIds = \is_array($event['rules'] ?? null) ? array_values(array_map(self::string(...), $event['rules'])) : [];
        $rules = $triggered = implode(', ', $ruleIds);

        $abuse = match (self::string($event['reason'] ?? '')) {
            'brute_force' => ['Brute force', 'BRUTE-FORCE'],
            'credential_stuffing' => ['Credential stuffing on '.self::string($event['account'] ?? '?'), 'STUFFING'],
            'not_found_scan' => ['404 scanning', 'SCAN-404'],
            default => null,
        };

        [$summary, $rules] = match (true) {
            $abuse !== null && $kind !== 'banned' => [$abuse[0].(isset($event['label']) ? ': '.self::string($event['label']) : ''), $abuse[1]],
            default => match ($kind) {
                'banned' => [
                    (self::string($ban['by'] ?? '') === 'auto' ? 'Automatic ban' : 'Ban').(isset($ban['reason']) ? ': '.self::string($ban['reason']) : ''),
                    self::string($ban['by'] ?? '') === 'auto' ? 'AUTO-BAN' : 'BAN',
                ],
                'rate' => ['', self::string($event['limit'] ?? 'flood')],
                'error' => [self::string($event['message'] ?? 'Internal error'), '—'],
                default => ['', $rules],
            },
        };

        $score = isset($event['score']) ? self::string($event['score']) : '—';
        $user = self::string($event['user_id'] ?? '');

        return [
            'id' => self::string($event['incident_id'] ?? ''),
            'short' => Format::shortId(self::string($event['incident_id'] ?? '')),
            'date' => Format::dateTime($event['timestamp'] ?? null),
            'time' => Format::time($event['timestamp'] ?? null),
            'ip' => self::string($event['ip'] ?? '—'),
            'method' => self::string($event['method'] ?? '—'),
            'uri' => self::string($event['path'] ?? ''),
            'route' => self::string($event['route'] ?? '') ?: '—',
            'ua' => self::string($event['user_agent'] ?? '') ?: '—',
            'user' => $user === '' ? 'Guest' : '#'.$user,
            'score' => $kind === 'banned' || $kind === 'rate' ? '—' : $score,
            'threshold' => self::string($event['threshold'] ?? ''),
            'kind' => $kind,
            'label' => $label,
            'badge' => $badge,
            'rules' => $rules === '' ? '—' : $rules,
            // Empty when "rules" is only a label ("AUTO-BAN", "SCAN-404"…).
            'ruleIds' => $rules === $triggered ? $ruleIds : [],
            'summary' => $summary,
            'matches' => $matches,
        ];
    }

    private static function string(mixed $value): string
    {
        return \is_scalar($value) ? (string) $value : '';
    }
}
