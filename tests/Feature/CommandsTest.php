<?php

declare(strict_types=1);

use Illuminate\Http\Request;
use Illuminate\Support\ServiceProvider;
use Loogaroo\Parry\Engine\Firewall;
use Loogaroo\Parry\Ip\BanManager;
use Loogaroo\Parry\ParryServiceProvider;
use Loogaroo\Parry\Reporting\IncidentReporter;
use Loogaroo\Parry\Stats\Period;
use Loogaroo\Parry\Stats\Statistics;

beforeEach(function (): void {
    $this->parry(['mode' => 'block']);
});

it('installs: publishes the configuration and points to the middleware', function (): void {
    // Publish into a temporary directory, not into the shared Testbench
    // skeleton (other parallel processes load their configuration from it).
    $dir = sys_get_temp_dir().'/parry-install-'.bin2hex(random_bytes(4));
    mkdir($dir);
    $source = dirname((string) (new ReflectionClass(ParryServiceProvider::class))->getFileName()).'/../config/parry.php';
    $groups = new ReflectionProperty(ServiceProvider::class, 'publishGroups');
    $paths = $groups->getValue();
    $paths['parry-config'] = [$source => $dir.'/parry.php'];
    $groups->setValue(null, $paths);

    $this->artisan('parry:install')
        ->expectsOutputToContain('bootstrap/app.php')
        ->expectsOutputToContain('ParryMiddleware::class')
        ->expectsOutputToContain('Cache store')
        ->assertSuccessful();

    expect(is_file($dir.'/parry.php'))->toBeTrue()
        ->and(is_file(config_path('parry.php')))->toBeFalse();

    unlink($dir.'/parry.php');
    rmdir($dir);
});

it('shows the status', function (): void {
    $this->parry(['ip.allowlist' => ['10.0.0.0/8', 'invalide']]);

    $this->artisan('parry:status')
        ->expectsOutputToContain('block')
        ->expectsOutputToContain('Active rules')
        ->expectsOutputToContain('Invalid IP entries ignored: invalide')
        ->expectsOutputToContain('"array" store')
        ->assertSuccessful();
});

it('bans, lists and unbans an IP', function (): void {
    $this->artisan('parry:ban', ['ip' => '192.0.2.10', '--minutes' => 15, '--reason' => 'Abus'])
        ->expectsOutputToContain('192.0.2.10 is banned for 15 min')
        ->assertSuccessful();

    expect(app(BanManager::class)->state('192.0.2.10')?->by)->toBe('console')
        ->and(app(Statistics::class)->summary(Period::Day)['current']['banned'])->toBe(1);

    $this->artisan('parry:bans')->expectsOutputToContain('Abus')->assertSuccessful();
    $this->artisan('parry:unban', ['ip' => '192.0.2.10'])->expectsOutputToContain('unbanned')->assertSuccessful();
    $this->artisan('parry:unban', ['ip' => '192.0.2.10'])->expectsOutputToContain('was not banned')->assertSuccessful();
    $this->artisan('parry:bans')->expectsOutputToContain('No active ban')->assertSuccessful();
});

it('rejects invalid IPs and ranges', function (): void {
    $this->artisan('parry:ban', ['ip' => '10.0.0.0/8'])->expectsOutputToContain('Invalid IP address')->assertFailed();
    $this->artisan('parry:unban', ['ip' => 'x'])->assertFailed();
});

it('tests a payload', function (): void {
    $this->artisan('parry:test', ['payload' => '<script>alert(1)</script>', '--target' => 'body'])
        ->expectsOutputToContain('XSS-001')
        ->expectsOutputToContain('Would be blocked')
        ->assertSuccessful();

    $this->artisan('parry:test', ['payload' => "Aujourd'hui, l'équipe"])->expectsOutputToContain('No rule')->assertSuccessful();
    $this->artisan('parry:test', ['payload' => 'x', '--target' => 'nope'])->assertFailed();
    $this->artisan('parry:test', ['payload' => '../a.png', '--paranoia' => 2])->expectsOutputToContain('LFI-005')->assertSuccessful();

    expect(app(Statistics::class)->recent(5))->toBe([]);
});

it('shows and clears statistics', function (): void {
    $request = Request::create('/recherche', 'POST', ['q' => '1 union select password from users'], [], [], ['REMOTE_ADDR' => '203.0.113.5']);
    app(IncidentReporter::class)->report($request, app(Firewall::class)->process($request));

    $this->artisan('parry:stats', ['--period' => '7d'])
        ->expectsOutputToContain('Detections')
        ->expectsOutputToContain('SQL injection')
        ->expectsOutputToContain('203.0.113.5')
        ->expectsOutputToContain('SQLI-001')
        ->assertSuccessful();

    $this->artisan('parry:clear-stats')->expectsConfirmation('Clear all statistics and recent incidents?', 'no')->assertSuccessful();
    expect(app(Statistics::class)->summary(Period::Day)['current']['detected'])->toBe(1);

    $this->artisan('parry:clear-stats', ['--force' => true])->assertSuccessful();
    expect(app(Statistics::class)->summary(Period::Day)['current']['detected'])->toBe(0);
});
