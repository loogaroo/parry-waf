<?php

declare(strict_types=1);

use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Http;

beforeEach(function (): void {
    $this->useCacheStore('array');
    Http::preventStrayRequests();

    $this->rows = fn (string $ip): array => array_column($this->getJson('/parry/api/ip?ip='.urlencode($ip))->assertOk()->json('rows'), 'value', 'label');
});

/**
 * @param  list<string>  $roles
 * @param  array<string, mixed>  $extra
 * @return array<string, mixed>
 */
function rdapEntity(array $roles, string $name, string $email = '', string $address = '', array $extra = []): array
{
    return ['roles' => $roles, 'vcardArray' => ['vcard', [
        ['fn', [], 'text', $name],
        ['adr', ['label' => $address], 'text', ['', '', '', '', '', '', '']],
        ['email', [], 'text', $email],
    ]]] + $extra;
}

$ripe = [
    'name' => 'RIPE-NCC', 'country' => 'NL', 'startAddress' => '193.0.0.0', 'endAddress' => '193.0.7.255',
    'cidr0_cidrs' => [['v4prefix' => '193.0.0.0', 'length' => 21]],
    'entities' => [
        rdapEntity(['registrant'], 'FT-BRX', extra: ['handle' => 'FT-BRX']),
        rdapEntity(['registrant'], 'RIPE Network Coordination Centre'),
        rdapEntity(['abuse'], 'Operations', 'abuse@example.net'),
    ],
];

it('shows the owner of the network, asked once to the registry', function () use ($ripe): void {
    Http::fake(['rdap.arin.net/*' => Http::response($ripe)]);

    $expected = [
        'Network owner' => 'RIPE Network Coordination Centre',
        'Network' => 'RIPE-NCC · 193.0.0.0/21',
        'Registered in' => class_exists(Locale::class) ? 'Netherlands' : 'NL',
        'Abuse contact' => 'abuse@example.net',
    ];

    expect(($this->rows)('193.0.6.139'))->toBe($expected)
        ->and(($this->rows)('193.0.6.139'))->toBe($expected);

    Http::assertSentCount(1);
    Http::assertSent(static fn (Request $request): bool => $request->url() === 'https://rdap.arin.net/registry/ip/193.0.6.139');
});

it('falls back to the team in charge when the registry names no owner', function (): void {
    $entity = static function (array $roles, string $kind, string $name, string $handle): array {
        $entity = rdapEntity($roles, $name, extra: ['handle' => $handle]);
        $entity['vcardArray'][1][] = ['kind', [], 'text', $kind];

        return $entity;
    };
    Http::fake(['*' => Http::response(['entities' => [
        $entity(['registrant'], 'individual', 'HOS-GUN', 'HOS-GUN'),
        $entity(['administrative'], 'individual', 'Jane Doe', 'JD1-RIPE'),
        $entity(['technical'], 'group', 'Routing team', 'RT1-RIPE'),
        $entity(['abuse'], 'group', 'Example Hosting GmbH', 'EH1-RIPE'),
    ]])]);

    expect(($this->rows)('5.9.1.1'))->toBe(['Network contact' => 'Example Hosting GmbH']);
});

it('reads the nested contacts and the postal address of ARIN answers', function (): void {
    Http::fake(['*' => Http::response([
        'name' => 'GOGL', 'startAddress' => '8.8.8.0', 'endAddress' => '8.8.8.255',
        'entities' => [rdapEntity(['registrant'], 'Google LLC', '', "1600 Amphitheatre Parkway\nMountain View\nUnited States", [
            'entities' => [rdapEntity(['abuse'], 'Abuse', 'abuse@example.com')],
        ])],
    ])]);

    expect(($this->rows)('8.8.8.8'))->toBe([
        'Network owner' => 'Google LLC',
        'Network' => 'GOGL · 8.8.8.0 – 8.8.8.255',
        'Registered in' => 'United States',
        'Abuse contact' => 'abuse@example.com',
    ]);
});

it('adds the location and the operator from the GeoLite2 databases, without any request', function (): void {
    config()->set('parry.ip_origin', [
        'rdap' => false,
        'city_database' => __DIR__.'/../Fixtures/geoip/GeoLite2-City-Test.mmdb',
        'asn_database' => __DIR__.'/../Fixtures/geoip/GeoLite2-ASN-Test.mmdb',
    ]);
    Http::fake();

    $rows = ($this->rows)('89.160.20.113');

    expect($rows['Location (approx.)'])->toStartWith('Linköping, ')->toEndWith(', Sweden')
        ->and($rows['Operator'])->toBe('Bredband2 AB (AS29518)');
    Http::assertNothingSent();
});

it('survives an unreachable registry and an unreadable database', function (): void {
    config()->set('parry.ip_origin.city_database', '/missing.mmdb');
    Http::fake(static fn () => throw new ConnectionException('timeout'));

    $this->getJson('/parry/api/ip?ip=8.8.8.8')->assertOk()
        ->assertJsonPath('rows', [])
        ->assertJsonPath('note', 'The Internet registry did not answer. Try again in a few minutes.');
});

it('never sends a private, reserved or invalid address', function (string $ip, int $status): void {
    Http::fake();

    $this->getJson('/parry/api/ip?ip='.urlencode($ip))->assertStatus($status);
    Http::assertNothingSent();
})->with([
    ['10.0.0.5', 200], ['127.0.0.1', 200], ['::1', 200], ['2001:db8::/64', 200], ['::ffff:192.168.1.1', 200],
    ['evil.example/../x', 422], ['', 422],
]);

it('requires access to the admin', function (): void {
    Gate::define('viewParry', static fn ($user = null): bool => false);

    $this->getJson('/parry/api/ip?ip=8.8.8.8')->assertForbidden();
});
