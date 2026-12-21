<?php

declare(strict_types=1);

use Loogaroo\Parry\Admin\Support\Format;
use Loogaroo\Parry\Admin\Support\LogReader;
use Loogaroo\Parry\Engine\Normalizer;
use Loogaroo\Parry\Engine\PayloadTester;
use Loogaroo\Parry\Engine\TargetSource;

it('formats numbers, durations and dates', function (): void {
    expect(Format::number(184230))->toBe('184,230')
        ->and(Format::percent(72, 100))->toBe('72%')
        ->and(Format::percent(1, 0))->toBe('—')
        ->and(Format::delta(104, 100))->toBe('+4%')
        ->and(Format::delta(97, 100))->toBe('−3%')
        ->and(Format::delta(5, 0))->toBe('new')
        ->and(Format::delta(0, 0))->toBe('—')
        ->and(Format::duration(57 * 60))->toBe('57 min')
        ->and(Format::duration(11 * 3600 + 18 * 60))->toBe('11h 18m')
        ->and(Format::duration(86400))->toBe('1d')
        ->and(Format::duration(6 * 86400 + 20 * 3600))->toBe('6d 20h')
        ->and(Format::bytes(1887437))->toBe('1.8 MB')
        ->and(Format::shortId('01JDZ8K3Q7M2X9TB4N6V0RCHWS'))->toBe('01JDZ8…CHWS');
});

it('traces the normalization steps', function (): void {
    $steps = (new Normalizer)->trace('1%27%20UNION%2F**%2FSELECT%20password');

    expect(array_column($steps, 'label'))->toBe(['URL decoding (pass 1)', 'Lowercase', 'SQL comments removed'])
        ->and(end($steps)['value'])->toBe("1' union select password")
        ->and((new Normalizer)->trace('bonjour'))->toBe([]);
});

it('tests a payload at a given paranoia level', function (): void {
    $tester = app(PayloadTester::class);

    expect($tester->analyze('../images/logo.png', TargetSource::Body, 1)['detections'])->toBe([])
        ->and($tester->analyze('../images/logo.png', TargetSource::Body, 2)['detections'][0]['rule'])->toBe('LFI-005')
        ->and($tester->analyze('sqlmap/1.7', TargetSource::Header)['blocked'])->toBeTrue();
});

describe('log reader', function (): void {
    beforeEach(function (): void {
        $this->dir = sys_get_temp_dir().'/parry-reader-'.bin2hex(random_bytes(4));
        mkdir($this->dir);
    });

    afterEach(function (): void {
        array_map('unlink', glob($this->dir.'/*') ?: []);
        rmdir($this->dir);
    });

    it('lists daily files, newest first', function (): void {
        file_put_contents($this->dir.'/parry-2026-11-27.log', "a\n");
        touch($this->dir.'/parry-2026-11-27.log', time() - 100);
        file_put_contents($this->dir.'/parry-2026-11-28.log', "b\n");
        file_put_contents($this->dir.'/laravel.log', "x\n");
        file_put_contents($this->dir.'/parry-evil.log', "x\n");

        $reader = new LogReader($this->dir.'/parry.log');

        expect(array_column($reader->files(), 'name'))->toBe(['parry-2026-11-28.log', 'parry-2026-11-27.log'])
            ->and($reader->resolve('laravel.log'))->toBeNull()
            ->and($reader->resolve('../parry-2026-11-28.log'))->toBeNull()
            ->and($reader->resolve(null))->toEndWith('parry-2026-11-28.log');
    });

    it('reads from the end, page by page, including past a block', function (): void {
        $file = $this->dir.'/parry.log';
        $lines = array_map(static fn (int $i): string => json_encode(['n' => $i, 'pad' => str_repeat('x', 300)]), range(1, 1000));
        file_put_contents($file, implode("\n", $lines)."\n");

        $reader = new LogReader($file);
        $seen = [];
        $before = null;

        do {
            $page = $reader->tail($file, 50, $before);
            foreach ($page['lines'] as $line) {
                $seen[] = json_decode($line, true)['n'];
            }
            $before = $page['next'];
        } while ($before !== null);

        expect($seen)->toBe(range(1000, 1));
    });

    it('filters lines and handles a file without a trailing newline', function (): void {
        $file = $this->dir.'/parry.log';
        file_put_contents($file, "alpha 1\nbeta 2\nalpha 3\nbeta 4");

        $reader = new LogReader($file);

        expect($reader->tail($file, 10)['lines'])->toBe(['beta 4', 'alpha 3', 'beta 2', 'alpha 1'])
            ->and($reader->tail($file, 10, null, static fn (string $l): bool => str_starts_with($l, 'alpha'))['lines'])->toBe(['alpha 3', 'alpha 1'])
            ->and($reader->tail($this->dir.'/absent.log')['lines'])->toBe([]);
    });
});
