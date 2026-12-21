<?php

declare(strict_types=1);

use Illuminate\Auth\Events\Failed;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Route;
use Loogaroo\Parry\Engine\Action;
use Loogaroo\Parry\Engine\Firewall;
use Loogaroo\Parry\Engine\Verdict;
use Loogaroo\Parry\Events\BruteForceDetected;
use Loogaroo\Parry\Events\IpBanned;
use Loogaroo\Parry\Http\Middleware\ParryMiddleware;
use Loogaroo\Parry\Ip\BanManager;
use Loogaroo\Parry\Ip\IpMatcher;
use Loogaroo\Parry\Stats\Statistics;

beforeEach(function (): void {
    $this->parry(['mode' => 'block']);

    Route::middleware(ParryMiddleware::class)->group(function (): void {
        Route::match(['GET', 'POST'], '/form', fn () => 'ok');
        Route::match(['GET', 'POST'], '/api/import', fn () => 'ok');
        Route::post('/login', function (Request $request) {
            Event::dispatch(new Failed('web', null, ['email' => $request->input('email'), 'password' => 'secret']));

            return response('Identifiants invalides', 422);
        });
    });
});

function verdictFor(Request $request): Verdict
{
    return app(Firewall::class)->inspect($request);
}

describe('incomplete inspection', function (): void {
    it('sees a payload hidden after padding (inspected value tail)', function (): void {
        $value = str_repeat('a', 20000).' 1 union select password from users';

        $verdict = verdictFor(Request::create('/form', 'POST', ['q' => $value]));

        expect($verdict->ruleIds())->toContain('SQLI-001')
            ->and($verdict->ruleIds())->toContain('PROTO-009')
            ->and($verdict->action)->toBe(Action::Block);
    });

    it('reports a partially inspected value, without blocking on its own', function (): void {
        $value = str_repeat("Aujourd'hui, l'équipe avance bien. ", 600);

        $verdict = verdictFor(Request::create('/form', 'POST', ['article' => $value]));

        expect($verdict->ruleIds())->toBe(['PROTO-009'])
            ->and($verdict->detections[0]->target)->toBe('body.article')
            ->and($verdict->score)->toBe(2)
            ->and($verdict->action)->toBe(Action::Log);
    });

    it('blocks an incomplete inspection on a strict path', function (): void {
        $this->parry(['inspection.strict_paths' => ['api/*']]);
        $value = str_repeat('x', 6000).'<payload in the middle>'.str_repeat('y', 6000);

        expect(verdictFor(Request::create('/api/import', 'POST', ['data' => $value]))->action)->toBe(Action::Block)
            ->and(verdictFor(Request::create('/form', 'POST', ['data' => $value]))->action)->toBe(Action::Log);
    });

    it('inspects content beyond the maximum depth', function (): void {
        $nested = '1 union select password from users';
        for ($i = 0; $i < 12; $i++) {
            $nested = ['n' => $nested];
        }

        $verdict = verdictFor(Request::create('/form', 'POST', ['data' => $nested]));

        expect($verdict->ruleIds())->toContain('SQLI-001')
            ->and($verdict->action)->toBe(Action::Block);
    });

    it('reports when the total budget is exceeded', function (): void {
        $this->parry(['inspection.max_total_length' => 1024]);
        $fields = array_fill_keys(array_map(static fn (int $i): string => 'f'.$i, range(1, 40)), str_repeat('z', 60));

        $verdict = verdictFor(Request::create('/form', 'POST', $fields));

        expect(array_column(array_map(static fn ($d) => ['t' => $d->target, 'r' => $d->ruleId], $verdict->detections), 't'))->toContain('request');
    });

    it('honors parameter exclusions', function (): void {
        $this->parry(['exclusions.parameters' => [['parameters' => ['article'], 'rules' => ['PROTO-009']]]]);

        expect(verdictFor(Request::create('/form', 'POST', ['article' => str_repeat('a ', 10000)]))->hasDetections())->toBeFalse();
    });
});

describe('IPv6 by prefix', function (): void {
    it('computes the subject of an IP', function (): void {
        expect(IpMatcher::subject('192.0.2.7'))->toBe('192.0.2.7')
            ->and(IpMatcher::subject('2001:db8:1:2:aaaa::1'))->toBe('2001:db8:1:2::/64')
            ->and(IpMatcher::subject('2001:db8:1:2::/64'))->toBe('2001:db8:1:2::/64')
            ->and(IpMatcher::subject('2001:db8::/48'))->toBeNull()
            ->and(IpMatcher::subject('10.0.0.0/8'))->toBeNull()
            ->and(IpMatcher::subject('2001:db8::1', 128))->toBe('2001:db8::1')
            ->and(IpMatcher::subject('::ffff:192.0.2.7'))->toBe('192.0.2.7');
    });

    it('bans the whole /64 of an IPv6 address', function (): void {
        app(BanManager::class)->ban('2001:db8:1:2::1', 10);

        expect(app(BanManager::class)->state('2001:db8:1:2:ffff:ffff:ffff:ffff'))->not->toBeNull()
            ->and(app(BanManager::class)->state('2001:db8:1:3::1'))->toBeNull()
            ->and(app(BanManager::class)->active()[0]->ip)->toBe('2001:db8:1:2::/64');
    });

    it('counts detections per /64: changing address does not bypass the auto-ban', function (): void {
        $this->parry(['ip.auto_ban.threshold' => 3]);

        foreach (range(1, 3) as $i) {
            $this->call('GET', '/form?q='.urlencode('1 union select a from b'), [], [], [], ['REMOTE_ADDR' => "2001:db8:aa:bb::{$i}"]);
        }

        $this->call('GET', '/form', [], [], [], ['REMOTE_ADDR' => '2001:db8:aa:bb::99'])->assertForbidden();
        $this->call('GET', '/form', [], [], [], ['REMOTE_ADDR' => '2001:db8:aa:cc::1'])->assertOk();
    });

    it('applies flood protection per /64', function (): void {
        $this->parry(['flood.per_ip' => ['max' => 2, 'decay' => 60]]);

        foreach (['::1', '::2'] as $suffix) {
            $this->call('GET', '/form', [], [], [], ['REMOTE_ADDR' => '2001:db8:f::'.ltrim($suffix, ':')])->assertOk();
        }

        $this->call('GET', '/form', [], [], [], ['REMOTE_ADDR' => '2001:db8:f::3'])->assertStatus(429);
    });

    it('uses the exact address when the prefix is 128', function (): void {
        $this->parry(['ip.ipv6_prefix' => 128]);

        app(BanManager::class)->ban('2001:db8::1', 10);

        expect(app(BanManager::class)->state('2001:db8::2'))->toBeNull()
            ->and(app(BanManager::class)->state('2001:db8::1'))->not->toBeNull();
    });
});

describe('force brute', function (): void {
    it('bans an IP after too many failed logins', function (): void {
        Event::fake([BruteForceDetected::class, IpBanned::class]);
        $this->parry(['abuse.brute_force.ip_attempts' => 3]);

        foreach (range(1, 3) as $_) {
            $this->post('/login', ['email' => 'zoe@exemple.fr'], ['REMOTE_ADDR' => '198.51.100.10'])->assertStatus(422);
        }

        Event::assertDispatched(BruteForceDetected::class, static fn (BruteForceDetected $e): bool => $e->scope === 'ip' && $e->attempts === 3);
        Event::assertDispatched(IpBanned::class, static fn (IpBanned $e): bool => $e->automatic && str_contains($e->ban->reason, 'failed logins'));

        $this->get('/form', ['REMOTE_ADDR' => '198.51.100.10'])->assertForbidden();
        expect(app(Statistics::class)->recent(5)[0]['reason'] ?? null)->toBe('brute_force');
    });

    it('reports credential stuffing on an account, without a ban, with the identifier masked', function (): void {
        Event::fake([BruteForceDetected::class]);
        $this->parry(['abuse.brute_force.account_attempts' => 4, 'abuse.brute_force.ip_attempts' => 100]);

        foreach (range(1, 4) as $i) {
            $this->post('/login', ['email' => 'Zoe@Exemple.fr'], ['REMOTE_ADDR' => "203.0.113.{$i}"]);
        }

        Event::assertDispatched(BruteForceDetected::class, static fn (BruteForceDetected $e): bool => $e->scope === 'account' && $e->account === 'zo***@exemple.fr' && $e->accountHash === hash('sha256', 'zoe@exemple.fr'));
        expect(app(BanManager::class)->active())->toBe([]);

        $event = app(Statistics::class)->recent(1)[0];
        expect($event['reason'])->toBe('credential_stuffing')
            ->and(json_encode($event))->not->toContain('zoe@exemple.fr');
    });

    it('logs without banning in detect mode, and honors the allowlist', function (): void {
        $this->parry(['mode' => 'detect', 'abuse.brute_force.ip_attempts' => 2, 'ip.allowlist' => ['192.0.2.200']]);

        foreach (range(1, 2) as $_) {
            $this->post('/login', ['email' => 'a@b.fr'], ['REMOTE_ADDR' => '198.51.100.11']);
            $this->post('/login', ['email' => 'a@b.fr'], ['REMOTE_ADDR' => '192.0.2.200']);
        }

        expect(app(BanManager::class)->active())->toBe([])
            ->and(array_column(app(Statistics::class)->recent(10), 'ip'))->toBe(['198.51.100.11']);
    });
});

describe('404 scanning', function (): void {
    beforeEach(function (): void {
        // As in an application: global middleware, which also sees URLs without a route.
        app(Kernel::class)->prependMiddleware(ParryMiddleware::class);
    });

    it('bans a client that piles up 404s', function (): void {
        $this->parry(['abuse.not_found.max' => 5]);

        foreach (range(1, 6) as $i) {
            $this->get('/inexistant-'.$i, ['REMOTE_ADDR' => '198.51.100.20'])->assertNotFound();
        }

        expect(app(BanManager::class)->state('198.51.100.20')?->reason)->toContain('404 responses')
            ->and(app(Statistics::class)->recent(1)[0]['reason'])->toBe('not_found_scan');
        $this->get('/form', ['REMOTE_ADDR' => '198.51.100.20'])->assertForbidden();
    });

    it('does not count non-404 responses nor allowed IPs', function (): void {
        $this->parry(['abuse.not_found.max' => 2, 'ip.allowlist' => ['192.0.2.50']]);

        foreach (range(1, 5) as $i) {
            $this->get('/form', ['REMOTE_ADDR' => '198.51.100.21'])->assertOk();
            $this->get('/absent-'.$i, ['REMOTE_ADDR' => '192.0.2.50'])->assertNotFound();
        }

        expect(app(BanManager::class)->active())->toBe([]);
    });
});

describe('Host header', function (): void {
    beforeEach(function (): void {
        $this->parry(['hosts.allowed' => ['exemple.fr', '*.exemple.fr']]);
    });

    it('accepts allowed hosts', function (string $host): void {
        $this->get('http://'.$host.'/form')->assertOk();
    })->with(['exemple.fr', 'www.exemple.fr', 'EXEMPLE.FR']);

    it('blocks a disallowed Host or X-Forwarded-Host', function (): void {
        $this->get('http://evil.example/form')->assertForbidden();
        $this->get('http://exemple.fr/form', ['X-Forwarded-Host' => 'evil.example'])->assertForbidden();
        $this->get('http://exemple.fr/form', ['X-Forwarded-Host' => 'www.exemple.fr:443'])->assertOk();

        expect(verdictFor(Request::create('http://evil.example/form'))->ruleIds())->toBe(['PROTO-010']);
    });

    it('checks nothing when the list is empty', function (): void {
        $this->parry(['hosts.allowed' => []]);

        $this->get('http://evil.example/form')->assertOk();
    });
});

describe('audit', function (): void {
    it('fails in production with APP_DEBUG', function (): void {
        config()->set('app.debug', true);

        $this->artisan('parry:audit', ['--production' => true])
            ->expectsOutputToContain('APP_DEBUG')
            ->expectsOutputToContain('blocking issue(s)')
            ->assertFailed();
    });

    it('succeeds with warnings outside production', function (): void {
        config()->set('app.debug', false);
        config()->set('app.key', 'base64:'.base64_encode(random_bytes(32)));
        $this->parry(['cache.store' => 'file']);
        app(Kernel::class)->prependMiddleware(ParryMiddleware::class);

        $this->artisan('parry:audit')->expectsOutputToContain('allowed hosts')->assertSuccessful();
    });

    it('reports a sensitive file in public/', function (): void {
        config()->set('app.debug', false);
        file_put_contents(public_path('.env'), 'APP_KEY=x');

        try {
            $this->artisan('parry:audit')->expectsOutputToContain('public/.env')->assertFailed();
        } finally {
            unlink(public_path('.env'));
        }
    });
});
