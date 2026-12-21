<?php

declare(strict_types=1);

use Illuminate\Auth\GenericUser;
use Illuminate\Support\Facades\Route;
use Loogaroo\Parry\Http\Middleware\ParryMiddleware;
use Loogaroo\Parry\Ip\BanManager;
use Loogaroo\Parry\Logging\JsonLineFormatter;
use Loogaroo\Parry\Logging\WafLogger;
use Loogaroo\Parry\ParryServiceProvider;
use Loogaroo\Parry\Tests\Fixtures\Rules\ThrowingRule;

beforeEach(function (): void {
    $this->logDir = sys_get_temp_dir().'/parry-logs-'.bin2hex(random_bytes(4));
    config()->set('logging.channels.parry.path', $this->logDir.'/parry.log');
    app('log')->forgetChannel('parry');

    $this->parry(['mode' => 'block']);

    Route::middleware(ParryMiddleware::class)->group(function (): void {
        Route::match(['GET', 'POST'], '/form', fn () => 'ok')->name('form');
        Route::post('/login', fn () => 'ok');
    });
});

afterEach(function (): void {
    foreach (glob($this->logDir.'/*') ?: [] as $file) {
        unlink($file);
    }
    @rmdir($this->logDir);
});

/**
 * @return list<array<string, mixed>>
 */
function parryLog(string $dir): array
{
    $lines = [];
    foreach (glob($dir.'/parry*.log') ?: [] as $file) {
        foreach (file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [] as $line) {
            $lines[] = json_decode($line, true, flags: JSON_THROW_ON_ERROR);
        }
    }

    return $lines;
}

it('registers the parry channel (daily, JSON) without overriding the application one', function (): void {
    expect(config('logging.channels.parry.driver'))->toBe('daily')
        ->and(config('logging.channels.parry.formatter'))->toBe(JsonLineFormatter::class);

    config()->set('logging.channels.parry', ['driver' => 'single', 'path' => '/tmp/x.log']);
    (new ParryServiceProvider(app()))->register();

    expect(config('logging.channels.parry.driver'))->toBe('single');
});

it('writes nothing for a clean request', function (): void {
    $this->post('/form', ['message' => "Aujourd'hui, l'équipe est au complet."])->assertOk();

    expect(parryLog($this->logDir))->toBe([]);
});

it('logs a block as one complete JSON line', function (): void {
    $response = $this->post('/form?page=2', ['q' => '1 union select password from users'], ['User-Agent' => 'Mozilla/5.0 Test']);
    $response->assertForbidden();

    $lines = parryLog($this->logDir);
    expect($lines)->toHaveCount(1);

    $event = $lines[0];
    preg_match('/[0-7][0-9A-HJKMNP-TV-Z]{25}/', (string) $response->getContent(), $m);

    expect($event)->toMatchArray([
        'incident_id' => $m[0],
        'action' => 'blocked',
        'level' => 'error',
        'mode' => 'block',
        'reason' => 'rules',
        'ip' => '127.0.0.1',
        'method' => 'POST',
        'path' => '/form',
        'score' => 5,
        'threshold' => 5,
        'rules' => ['SQLI-001'],
        'categories' => ['sqli'],
        'user_agent' => 'Mozilla/5.0 Test',
        'user_id' => null,
    ])->and($event['matches'][0])->toBe([
        'rule' => 'SQLI-001',
        'category' => 'sqli',
        'score' => 5,
        'target' => 'body.q',
        'excerpt' => 'union select password from',
    ])->and($event['timestamp'])->toMatch('/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}[+-]\d\d:\d\d$/');
});

it('logs a detection in detect mode, with the authenticated user', function (): void {
    $this->parry(['mode' => 'detect']);

    $this->actingAs(new GenericUser(['id' => 42]))
        ->post('/form', ['q' => '<script>alert(1)</script>'])
        ->assertOk();

    expect(parryLog($this->logDir)[0])->toMatchArray([
        'action' => 'detected',
        'level' => 'warning',
        'mode' => 'detect',
        'user_id' => '42',
        'route' => 'form',
    ]);
});

it('masks sensitive values and card numbers', function (): void {
    $this->parry(['mode' => 'detect', 'block_threshold' => 100]);

    $this->post('/form', [
        'password' => "' or '1'='1",
        'comment' => "' or 1=1 -- carte 4111 1111 1111 1111",
    ])->assertOk();

    $raw = implode("\n", array_map('file_get_contents', glob($this->logDir.'/parry*.log') ?: []));
    $matches = array_column(parryLog($this->logDir)[0]['matches'], 'excerpt', 'target');

    expect($matches['body.password'])->toBe('[redacted]')
        ->and($raw)->not->toContain("'1'='1")
        ->and($raw)->not->toContain('4111');
});

it('prevents line injection in the log file', function (): void {
    $this->parry(['mode' => 'detect']);

    $this->post('/form', ['q' => "<script>\n{\"action\":\"forged\"}\n</script>"], ['User-Agent' => "Evil\r\n{\"action\":\"forged\"}"])->assertOk();

    $lines = parryLog($this->logDir);

    expect($lines)->toHaveCount(1)
        ->and($lines[0]['action'])->toBe('detected')
        ->and($lines[0]['user_agent'])->toBe('Evil\r\n{"action":"forged"}');
});

it('logs automatic bans', function (): void {
    $this->parry(['ip.auto_ban.threshold' => 2]);

    $this->post('/form', ['q' => '1 union select password from users'])->assertForbidden();
    $this->post('/form', ['q' => '1 union select password from users'])->assertForbidden();

    $actions = array_column(parryLog($this->logDir), 'action');
    $ban = array_values(array_filter(parryLog($this->logDir), static fn ($e) => $e['action'] === 'banned'))[0];

    expect($actions)->toBe(['blocked', 'blocked', 'banned'])
        ->and($ban['ban'])->toMatchArray(['minutes' => 60, 'offenses' => 0, 'by' => 'auto'])
        ->and($ban['ip'])->toBe('127.0.0.1');
});

it('does not log requests from a banned IP, unless asked to', function (): void {
    app(BanManager::class)->ban('127.0.0.1', 10);

    $this->get('/form')->assertForbidden();
    expect(parryLog($this->logDir))->toBe([]);

    $this->parry(['logging.banned_requests' => true]);
    $this->get('/form')->assertForbidden();

    expect(parryLog($this->logDir)[0])->toMatchArray(['action' => 'blocked', 'reason' => 'banned'])
        ->and(parryLog($this->logDir)[0]['ban']['minutes'])->toBe(10);
});

it('logs flood limiting', function (): void {
    $this->parry(['flood.groups' => ['auth' => ['paths' => ['login'], 'methods' => ['POST'], 'max' => 1, 'decay' => 60]]]);

    $this->post('/login')->assertOk();
    $this->post('/login')->assertStatus(429);

    expect(parryLog($this->logDir))->toHaveCount(1)
        ->and(parryLog($this->logDir)[0])->toMatchArray(['action' => 'rate_limited', 'level' => 'notice', 'limit' => 'group:auth']);
});

it('logs internal WAF errors when failing open', function (): void {
    $this->withRules([ThrowingRule::class]);

    $this->post('/form', ['q' => 'boom!'])->assertOk();

    $event = parryLog($this->logDir)[0];

    expect($event['action'])->toBe('error')
        ->and($event['level'])->toBe('critical')
        ->and($event['message'])->toContain('RuntimeException: Internal WAF failure');
});

it('honors the levels configured per action', function (): void {
    $this->parry(['logging.levels.blocked' => 'alert']);

    $this->post('/form', ['q' => '<script>alert(1)</script> union select a, b from c']);

    expect(parryLog($this->logDir)[0]['level'])->toBe('alert');
});

it('logs manual bans and unbans', function (): void {
    $logger = app(WafLogger::class);
    $logger->banChange('banned', app(BanManager::class)->ban('192.0.2.1', 15, 'Abus'), 'console');
    $logger->banChange('unbanned', '192.0.2.1', 'console');

    expect(array_column(parryLog($this->logDir), 'action'))->toBe(['banned', 'unbanned'])
        ->and(parryLog($this->logDir)[0]['ban']['reason'])->toBe('Abus');
});
