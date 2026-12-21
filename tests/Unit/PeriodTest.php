<?php

declare(strict_types=1);

use Illuminate\Support\Carbon;
use Loogaroo\Parry\Stats\Granularity;
use Loogaroo\Parry\Stats\Period;

it('parses the input periods', function (): void {
    expect(Period::fromInput('1h'))->toBe(Period::Hour)
        ->and(Period::fromInput('7d'))->toBe(Period::Week)
        ->and(Period::fromInput('7j'))->toBe(Period::Week)
        ->and(Period::fromInput('30D'))->toBe(Period::Month)
        ->and(Period::fromInput('whatever'))->toBe(Period::Day)
        ->and(Period::fromInput(null))->toBe(Period::Day);
});

it('maps each period to its granularity and bar count', function (Period $period, Granularity $granularity, int $bars): void {
    expect($period->granularity())->toBe($granularity)
        ->and(intdiv($period->buckets(), $period->bucketsPerBar()))->toBe($bars);
})->with([
    [Period::Hour, Granularity::Minute, 12],
    [Period::Day, Granularity::Hour, 24],
    [Period::Week, Granularity::Day, 7],
    [Period::Month, Granularity::Day, 30],
]);

it('computes bucket ranges, including across two days', function (): void {
    $now = Carbon::parse('2026-03-01 00:01:30');

    expect(Granularity::Minute->range($now, 3))->toBe(['202602282359', '202603010000', '202603010001'])
        ->and(Granularity::Hour->range($now, 2))->toBe(['2026022823', '2026030100'])
        ->and(Granularity::Day->range($now, 2))->toBe(['20260228', '20260301']);
});

it('sizes the bucket retention', function (): void {
    $retention = ['minute' => 120, 'hour' => 168, 'day' => 90];

    expect(Granularity::Minute->ttl($retention))->toBe(120 * 60 + 60)
        ->and(Granularity::Hour->ttl($retention))->toBe(168 * 3600 + 3600)
        ->and(Granularity::Day->ttl($retention))->toBe(91 * 86400);
});
