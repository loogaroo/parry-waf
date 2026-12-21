<?php

declare(strict_types=1);

use Loogaroo\Parry\Support\Ulid;
use Loogaroo\Parry\Support\Wildcard;

it('generates valid and unique ULIDs', function (): void {
    $ids = array_map(static fn (): string => Ulid::generate(), range(1, 200));

    expect(array_unique($ids))->toHaveCount(200);

    foreach ($ids as $id) {
        expect(strlen($id))->toBe(26)
            ->and(Ulid::isValid($id))->toBeTrue();
    }
});

it('encodes the timestamp for chronological sorting', function (): void {
    $earlier = Ulid::generate(1_700_000_000_000);
    $later = Ulid::generate(1_700_000_000_001);

    expect(strcmp(substr($earlier, 0, 10), substr($later, 0, 10)))->toBeLessThan(0)
        ->and(substr(Ulid::generate(0), 0, 10))->toBe('0000000000');
});

it('rejects invalid identifiers', function (string $value): void {
    expect(Ulid::isValid($value))->toBeFalse();
})->with(['', 'abc', '01JDZ8K3Q7M2X9TB4N6V0RCHW', '01JDZ8K3Q7M2X9TB4N6V0RCHWI', '81JDZ8K3Q7M2X9TB4N6V0RCHWS']);

it('compiles wildcard patterns like Str::is', function (): void {
    $regex = Wildcard::compile(['admin/*', 'stripe/webhook', '/', ' ', 42]);

    expect(Wildcard::matches($regex, 'admin/users/1'))->toBeTrue()
        ->and(Wildcard::matches($regex, 'stripe/webhook'))->toBeTrue()
        ->and(Wildcard::matches($regex, '/'))->toBeTrue()
        ->and(Wildcard::matches($regex, 'stripe/webhook/x'))->toBeFalse()
        ->and(Wildcard::matches($regex, 'administration'))->toBeFalse()
        ->and(Wildcard::matches($regex, 'Admin/users'))->toBeFalse();
});

it('ignores an empty list', function (): void {
    expect(Wildcard::compile([]))->toBeNull()
        ->and(Wildcard::matches(null, 'x'))->toBeFalse();
});

it('escapes special characters in patterns', function (): void {
    $regex = Wildcard::compile(['api/v1.0/(test)#']);

    expect(Wildcard::matches($regex, 'api/v1.0/(test)#'))->toBeTrue()
        ->and(Wildcard::matches($regex, 'api/v1x0/(test)#'))->toBeFalse();
});
