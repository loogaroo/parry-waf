<?php

declare(strict_types=1);

use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Http;
use Loogaroo\Parry\Admin\Support\IpOrigin;

beforeEach(function (): void {
    $this->directory = sys_get_temp_dir().'/parry-geoip-'.bin2hex(random_bytes(6));
    config()->set('parry.ip_origin', [
        'rdap' => false,
        'maxmind_account_id' => 123456,
        'maxmind_license_key' => 'secret-key',
        'city_database' => $this->directory.'/city.mmdb',
        'asn_database' => $this->directory.'/asn.mmdb',
    ]);
    Http::preventStrayRequests();
});

afterEach(fn () => File::deleteDirectory($this->directory));

/** Archive in MaxMind's layout: dated directory, notices, then the database. */
function geoArchive(string $edition, ?string $content = null): string
{
    $tar = sys_get_temp_dir().'/parry-'.bin2hex(random_bytes(6)).'.tar';
    $archive = new PharData($tar);
    $archive->addFromString("{$edition}_20261201/COPYRIGHT.txt", str_repeat('MaxMind ', 100));
    $archive->addFromString("{$edition}_20261201/{$edition}.mmdb", $content ?? (string) file_get_contents(__DIR__."/../Fixtures/geoip/{$edition}-Test.mmdb"));
    unset($archive);
    $bytes = (string) gzencode((string) file_get_contents($tar));
    unlink($tar);

    return $bytes;
}

it('downloads the databases, then uses them without downloading again', function (): void {
    Http::fake([
        '*/GeoLite2-City/*' => static fn () => Http::response(geoArchive('GeoLite2-City')),
        '*/GeoLite2-ASN/*' => static fn () => Http::response(geoArchive('GeoLite2-ASN')),
    ]);

    $this->artisan('parry:update-geoip')->assertSuccessful()->doesntExpectOutputToContain('secret-key');

    expect(md5_file($this->directory.'/city.mmdb'))->toBe(md5_file(__DIR__.'/../Fixtures/geoip/GeoLite2-City-Test.mmdb'))
        ->and(File::files($this->directory))->toHaveCount(2);
    // The key travels in the Authorization header, never in the URL.
    Http::assertSent(static fn (Request $r): bool => $r->hasHeader('Authorization', 'Basic '.base64_encode('123456:secret-key')) && ! str_contains($r->url(), 'secret-key'));

    expect(app(IpOrigin::class)->lookup('89.160.20.113')['rows'][1]['value'])->toBe('Bredband2 AB (AS29518)');

    $this->artisan('parry:update-geoip')->assertSuccessful();
    Http::assertSentCount(2);
    $this->artisan('parry:update-geoip --force')->assertSuccessful();
    Http::assertSentCount(4);
});

it('keeps the current database when the download fails', function (int $status, ?string $body, string $message): void {
    File::ensureDirectoryExists($this->directory);
    File::put($this->directory.'/city.mmdb', 'current');
    Http::fake(['*' => Http::response($body ?? geoArchive('GeoLite2-City', 'not a database'), $status)]);

    $this->artisan('parry:update-geoip --force')->expectsOutputToContain($message)->assertFailed();

    expect(File::get($this->directory.'/city.mmdb'))->toBe('current')
        ->and(File::files($this->directory))->toHaveCount(1);
})->with([
    'wrong key' => [401, 'Invalid', 'refused the account ID'],
    'limit' => [429, '', 'daily download limit'],
    'truncated' => [200, substr(geoArchive('GeoLite2-City'), 0, 2000), 'archive is incomplete'],
    'not an archive' => [200, '<html>', 'archive is incomplete'],
    'invalid database' => [200, null, 'database is invalid'],
]);

it('asks for the credentials', function (): void {
    config()->set('parry.ip_origin.maxmind_license_key', null);

    $this->artisan('parry:update-geoip')->expectsOutputToContain('MAXMIND_LICENSE_KEY')->assertFailed();
});
