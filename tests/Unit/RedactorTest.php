<?php

declare(strict_types=1);

use Loogaroo\Parry\Logging\JsonLineFormatter;
use Loogaroo\Parry\Logging\Redactor;
use Monolog\Level;
use Monolog\LogRecord;

beforeEach(function (): void {
    $this->redactor = new Redactor(['password', 'token', 'secret', 'authorization', 'cookie', 'card', 'iban']);
});

it('masks the values of sensitive keys, by substring and case-insensitively', function (string $target): void {
    expect($this->redactor->isSensitive($target))->toBeTrue()
        ->and($this->redactor->excerpt($target, "' or 1=1--"))->toBe(Redactor::MASK);
})->with(['body.password', 'body.new_password', 'body.user.Password_Confirmation', 'query.access_token', 'body._token', 'header.authorization', 'cookie.session', 'body.client_secret', 'body.iban']);

it('does not mask other keys', function (string $target): void {
    expect($this->redactor->isSensitive($target))->toBeFalse();
})->with(['body.email', 'query.q', 'header.user-agent', 'path', 'param.search']);

it('masks valid card numbers (Luhn), not other numbers', function (): void {
    expect($this->redactor->excerpt('body.q', 'card 4111 1111 1111 1111 exp'))->toBe('card [card] exp')
        ->and($this->redactor->excerpt('body.q', '5555-5555-5555-4444'))->toBe('[card]')
        ->and($this->redactor->excerpt('body.q', '4111111111111111'))->toBe('[card]')
        ->and($this->redactor->excerpt('body.q', '1234 5678 9012 3456'))->toBe('1234 5678 9012 3456')
        ->and($this->redactor->excerpt('body.q', '+33 6 12 34 56 78'))->toBe('+33 6 12 34 56 78')
        ->and($this->redactor->excerpt('body.q', 'FR76 3000 6000 0112 3456 7890 189'))->not->toContain('[card]FR');
});

it('escapes control characters and truncates', function (): void {
    expect($this->redactor->clean("a\nb\r\nc\0d\te\x1b", 100))->toBe('a\nb\r\nc\x00d\te\x1b')
        ->and($this->redactor->clean(str_repeat('é', 300), 200))->toBe(str_repeat('é', 200).'…')
        ->and($this->redactor->excerpt('body.q', str_repeat('x', 250), 200))->toHaveLength(201);
});

it('remplace l\'UTF-8 invalide', function (): void {
    expect(mb_check_encoding($this->redactor->clean("abc\xff\xfedef"), 'UTF-8'))->toBeTrue();
});

it('formats one JSON line per event', function (): void {
    $formatter = new JsonLineFormatter;
    $record = new LogRecord(new DateTimeImmutable, 'parry', Level::Error, 'parry.blocked', [
        'action' => 'blocked',
        'excerpt' => "<script>\nalert(1)\r\n</script>\u{2028}",
        'bin' => "\xff",
    ]);

    $line = $formatter->format($record);

    expect(substr_count($line, "\n"))->toBe(1)
        ->and(str_ends_with($line, "\n"))->toBeTrue()
        ->and(json_decode($line, true)['excerpt'])->toBe("<script>\nalert(1)\r\n</script>\u{2028}")
        ->and($line)->not->toContain("\u{2028}");
});

it('keeps non-Parry messages in a minimal form', function (): void {
    $line = (new JsonLineFormatter)->format(new LogRecord(new DateTimeImmutable, 'parry', Level::Info, 'Bonjour', []));

    expect(json_decode($line, true))->toMatchArray(['action' => 'message', 'level' => 'info', 'message' => 'Bonjour']);
});
