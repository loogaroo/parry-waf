<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Console;

use Illuminate\Console\Command;
use Loogaroo\Parry\Engine\PayloadTester;
use Loogaroo\Parry\Engine\TargetSource;

/**
 * Tests a payload against the rules, without logging anything.
 */
final class TestCommand extends Command
{
    protected $signature = 'parry:test {payload : Value to analyze} {--target=query : query, body, header, cookie, path, param, file} {--paranoia= : Paranoia level (1 to 4)}';

    protected $description = 'Tells which rules match a value (nothing is logged).';

    public function handle(PayloadTester $tester): int
    {
        $target = TargetSource::tryFrom((string) $this->option('target'));

        if ($target === null) {
            $this->components->error('Unknown target. Possible values: '.implode(', ', array_map(static fn (TargetSource $s): string => $s->value, TargetSource::cases())).'.');

            return self::FAILURE;
        }

        $paranoia = $this->option('paranoia');
        $result = $tester->analyze((string) $this->argument('payload'), $target, is_numeric($paranoia) ? (int) $paranoia : null);

        foreach ($result['steps'] as $i => $step) {
            $this->components->twoColumnDetail(($i + 1).'. '.$step['label'], $this->escape($step['value']));
        }
        if ($result['steps'] !== []) {
            $this->newLine();
        }

        if ($result['detections'] === []) {
            $this->components->info('No rule triggered (paranoia '.$result['paranoia'].').');

            return self::SUCCESS;
        }

        $this->table(['Rule', 'Category', 'Description', 'Score', 'Excerpt'], array_map(fn (array $d): array => [
            $d['rule'].($d['critical'] ? ' (critique)' : ''),
            $d['category']->label(),
            $d['description'],
            '+'.$d['score'],
            $this->escape($d['excerpt']),
        ], $result['detections']));

        $verdict = \sprintf('Score %d / threshold %d (paranoia %d)', $result['score'], $result['threshold'], $result['paranoia']);
        $result['blocked'] ? $this->components->error('Would be blocked — '.$verdict) : $this->components->warn('Detected, below the threshold — '.$verdict);

        return self::SUCCESS;
    }

    /**
     * Neutralizes console style tags and control characters.
     */
    private function escape(string $value): string
    {
        return (string) preg_replace_callback('/[\x00-\x1f\x7f]/', static fn (array $m): string => \sprintf('\x%02x', \ord($m[0])), str_replace('<', '\<', $value));
    }
}
