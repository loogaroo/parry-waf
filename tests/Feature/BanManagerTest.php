<?php

declare(strict_types=1);

use Illuminate\Support\Carbon;
use Loogaroo\Parry\Ip\BanManager;
use Loogaroo\Parry\Ip\IpState;

dataset('stores', ['array', 'file', 'database', 'redis']);

function bans(): BanManager
{
    return app(BanManager::class);
}

it('bans, lists and unbans an IP', function (string $store): void {
    $this->useCacheStore($store);

    $state = bans()->ban('192.0.2.10', 30, 'Test manuel', 'console');

    expect($state->isBan())->toBeTrue()
        ->and($state->remainingSeconds())->toBeBetween(1799, 1800)
        ->and(bans()->state('192.0.2.10')?->reason)->toBe('Test manuel')
        ->and(array_map(static fn (IpState $s) => $s->ip, bans()->active()))->toBe(['192.0.2.10']);

    expect(bans()->unban('192.0.2.10'))->toBeTrue()
        ->and(bans()->state('192.0.2.10'))->toBeNull()
        ->and(bans()->active())->toBe([])
        ->and(bans()->unban('192.0.2.10'))->toBeFalse();
})->with('stores');

it('expires bans', function (string $store): void {
    $this->useCacheStore($store);

    bans()->ban('2001:db8::5', 10);
    Carbon::setTestNow(Carbon::now()->addMinutes(11));

    try {
        expect(bans()->state('2001:db8::5'))->toBeNull()
            ->and(bans()->active())->toBe([]);
    } finally {
        Carbon::setTestNow();
    }
})->with(['array', 'file', 'database']);

it('normalizes IPs and rejects invalid addresses', function (): void {
    bans()->ban('::ffff:192.0.2.20');

    expect(bans()->state('192.0.2.20'))->not->toBeNull()
        ->and(bans()->state('192.0.2.20')?->ip)->toBe('192.0.2.20');

    bans()->ban('not-an-ip');
})->throws(InvalidArgumentException::class);

it('temporarily allows an IP in place of a ban', function (): void {
    bans()->ban('192.0.2.30');
    bans()->allow('192.0.2.30', 60, 'Prestataire');

    expect(bans()->state('192.0.2.30')?->type)->toBe(IpState::ALLOW)
        ->and(bans()->active(IpState::BAN))->toBe([])
        ->and(bans()->active(IpState::ALLOW))->toHaveCount(1);
});

it('bans automatically after N detections in the window', function (string $store): void {
    $this->useCacheStore($store)->parry(['ip.auto_ban.threshold' => 3, 'ip.auto_ban.ban_minutes' => 60]);

    expect(bans()->recordOffense('192.0.2.40'))->toBeNull()
        ->and(bans()->recordOffense('192.0.2.40'))->toBeNull();

    $ban = bans()->recordOffense('192.0.2.40');

    expect($ban)->not->toBeNull()
        ->and($ban?->by)->toBe('auto')
        ->and($ban?->remainingSeconds())->toBeBetween(3599, 3600)
        ->and(bans()->offenses('192.0.2.40'))->toBe(1)
        ->and(bans()->state('192.0.2.40'))->not->toBeNull();
})->with('stores');

it('extends ban durations for repeat offenders, with a cap', function (): void {
    $this->parry(['ip.auto_ban.threshold' => 1, 'ip.auto_ban.ban_minutes' => 60, 'ip.auto_ban.multiplier' => 2, 'ip.auto_ban.max_ban_minutes' => 300]);

    $durations = [];
    for ($i = 0; $i < 4; $i++) {
        $durations[] = intdiv((int) bans()->recordOffense('192.0.2.50')?->remainingSeconds(), 60);
    }

    expect($durations)->toBe([60, 120, 240, 300])
        ->and(bans()->durationFor(0))->toBe(60);
});

it('keeps detections between two requests but resets the window after a ban', function (): void {
    $this->parry(['ip.auto_ban.threshold' => 2]);

    bans()->recordOffense('192.0.2.60');
    expect(bans()->recordOffense('192.0.2.60'))->not->toBeNull();

    bans()->unban('192.0.2.60');
    expect(bans()->recordOffense('192.0.2.60'))->toBeNull();
});

it('does not ban when auto-ban is disabled', function (): void {
    $this->parry(['ip.auto_ban.enabled' => false, 'ip.auto_ban.threshold' => 1]);

    expect(bans()->recordOffense('192.0.2.70'))->toBeNull();
});

it('clears all bans', function (): void {
    bans()->ban('192.0.2.80');
    bans()->allow('192.0.2.81', 5);

    expect(bans()->flush())->toBe(2)
        ->and(bans()->active())->toBe([])
        ->and(bans()->state('192.0.2.80'))->toBeNull();
});
