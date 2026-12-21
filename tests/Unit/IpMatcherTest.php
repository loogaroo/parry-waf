<?php

declare(strict_types=1);

use Loogaroo\Parry\Ip\IpMatcher;

it('matches exact IPv4 addresses and CIDR ranges', function (): void {
    $matcher = new IpMatcher(['192.0.2.10', '10.0.0.0/8', '198.51.100.0/24', '203.0.113.7/32']);

    expect($matcher->matches('192.0.2.10'))->toBeTrue()
        ->and($matcher->matches('192.0.2.11'))->toBeFalse()
        ->and($matcher->matches('10.255.3.4'))->toBeTrue()
        ->and($matcher->matches('11.0.0.1'))->toBeFalse()
        ->and($matcher->matches('198.51.100.255'))->toBeTrue()
        ->and($matcher->matches('198.51.101.0'))->toBeFalse()
        ->and($matcher->matches('203.0.113.7'))->toBeTrue();
});

it('handles prefixes not aligned on a byte', function (): void {
    $matcher = new IpMatcher(['172.16.0.0/12', '192.0.2.64/26']);

    expect($matcher->matches('172.31.255.255'))->toBeTrue()
        ->and($matcher->matches('172.32.0.0'))->toBeFalse()
        ->and($matcher->matches('192.0.2.64'))->toBeTrue()
        ->and($matcher->matches('192.0.2.127'))->toBeTrue()
        ->and($matcher->matches('192.0.2.128'))->toBeFalse()
        ->and($matcher->matches('192.0.2.63'))->toBeFalse();
});

it('matches exact IPv6 addresses and ranges', function (): void {
    $matcher = new IpMatcher(['2001:db8::1', '2001:db8:abcd::/48', 'fd00::/8']);

    expect($matcher->matches('2001:db8::1'))->toBeTrue()
        ->and($matcher->matches('2001:0db8:0000:0000:0000:0000:0000:0001'))->toBeTrue()
        ->and($matcher->matches('2001:db8::2'))->toBeFalse()
        ->and($matcher->matches('2001:db8:abcd:12::5'))->toBeTrue()
        ->and($matcher->matches('2001:db8:abce::5'))->toBeFalse()
        ->and($matcher->matches('fdab::1'))->toBeTrue()
        ->and($matcher->matches('fe80::1'))->toBeFalse();
});

it('does not mix up IPv4 and IPv6', function (): void {
    $matcher = new IpMatcher(['0.0.0.0/0']);

    expect($matcher->matches('203.0.113.1'))->toBeTrue()
        ->and($matcher->matches('2001:db8::1'))->toBeFalse()
        ->and((new IpMatcher(['::/0']))->matches('203.0.113.1'))->toBeFalse();
});

it('treats IPv4-mapped IPv6 addresses as IPv4', function (): void {
    $matcher = new IpMatcher(['192.0.2.0/24', '::ffff:198.51.100.0/120']);

    expect($matcher->matches('::ffff:192.0.2.5'))->toBeTrue()
        ->and($matcher->matches('198.51.100.9'))->toBeTrue()
        ->and(IpMatcher::normalize('::ffff:192.0.2.5'))->toBe('192.0.2.5')
        ->and(IpMatcher::normalize('2001:0DB8::0001'))->toBe('2001:db8::1')
        ->and(IpMatcher::normalize('not an ip'))->toBeNull();
});

it('ignores and reports invalid entries', function (): void {
    $matcher = new IpMatcher(['192.0.2.1', 'n-importe-quoi', '10.0.0.0/33', '2001:db8::/129', '10.0.0.0/x', '', 42]);

    expect($matcher->invalidEntries())->toBe(['n-importe-quoi', '10.0.0.0/33', '2001:db8::/129', '10.0.0.0/x'])
        ->and($matcher->matches('192.0.2.1'))->toBeTrue()
        ->and($matcher->matches('n-importe-quoi'))->toBeFalse()
        ->and($matcher->matches(null))->toBeFalse()
        ->and((new IpMatcher([]))->isEmpty())->toBeTrue();
});
