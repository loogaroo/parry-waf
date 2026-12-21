<?php

declare(strict_types=1);

it('merges the default configuration', function (): void {
    expect(config('parry.mode'))->toBe('detect')
        ->and(config('parry.block_threshold'))->toBe(5)
        ->and(config('parry.cache.store'))->toBeNull()
        ->and(config('parry.admin.path'))->toBe('parry');
});

it('registers the parry view namespace', function (): void {
    $html = view('parry::block', ['incidentId' => '01JTEST'])->render();

    expect($html)->toContain('01JTEST')
        ->not->toContain('Parry')
        ->not->toContain('parry');
});
