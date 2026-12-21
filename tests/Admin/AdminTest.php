<?php

declare(strict_types=1);

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Gate;
use Loogaroo\Parry\Admin\Http\Controllers\AssetController;
use Loogaroo\Parry\Admin\Support\LogLine;
use Loogaroo\Parry\Engine\Firewall;
use Loogaroo\Parry\Ip\BanManager;
use Loogaroo\Parry\Ip\IpState;
use Loogaroo\Parry\Reporting\IncidentReporter;
use Loogaroo\Parry\Stats\Period;
use Loogaroo\Parry\Stats\Statistics;

beforeEach(function (): void {
    $this->parry(['mode' => 'block']);
    @array_map('unlink', glob(sys_get_temp_dir().'/parry-admin-tests/*') ?: []);
});

/** Simulates a full attack (inspection + report). */
function seedAttack(string $payload, string $ip = '203.0.113.7'): void
{
    $request = Request::create('/recherche', 'POST', ['q' => $payload], [], [], ['REMOTE_ADDR' => $ip, 'HTTP_USER_AGENT' => 'Mozilla/5.0 <img src=x onerror=alert(2)>']);
    $verdict = app(Firewall::class)->process($request);
    app(IncidentReporter::class)->report($request, $verdict);
}

describe('access', function (): void {
    it('denies access without a Gate outside the local environment', function (): void {
        Gate::define('viewParry', static fn ($user = null): bool => false);

        $this->get('/parry')->assertForbidden();
    });

    it('always allows the local environment', function (): void {
        Gate::define('viewParry', static fn ($user = null): bool => false);
        $this->app['env'] = 'local';

        $this->get('/parry')->assertOk();
    });

    it('uses the configured prefix', function (): void {
        expect(route('parry.dashboard', [], false))->toBe('/parry');
    });

    it('applies strict security headers', function (): void {
        $response = $this->get('/parry')->assertOk();

        $csp = (string) $response->headers->get('Content-Security-Policy');

        expect($csp)->toContain("default-src 'none'")
            ->toContain("script-src 'self' 'nonce-")
            ->toContain("img-src 'self' data:")
            ->toContain("frame-ancestors 'none'")
            ->not->toContain('http')
            ->and($response->headers->get('X-Frame-Options'))->toBe('DENY')
            ->and($response->headers->get('X-Content-Type-Options'))->toBe('nosniff')
            ->and($response->headers->get('Referrer-Policy'))->toBe('same-origin')
            ->and((string) $response->headers->get('Cache-Control'))->toContain('no-store');
    });

    it('uses no external resource', function (string $uri): void {
        $html = (string) $this->get($uri)->assertOk()->getContent();

        preg_match_all('/(?:src|href|action)="([^"]+)"/', $html, $m);
        foreach ($m[1] as $url) {
            expect(str_starts_with($url, 'http://localhost') || str_starts_with($url, '/') || str_starts_with($url, '#'))->toBeTrue($url);
        }

        expect(substr_count($html, '<script src='))->toBe(1)
            ->and($html)->not->toContain(' style=')
            ->and($html)->not->toMatch('/<script(?![^>]*(?:src=|type="application\/json"))/');
    })->with(['/parry', '/parry/incidents', '/parry/top', '/parry/ip', '/parry/logs', '/parry/config', '/parry/tester']);
});

describe('pages', function (): void {
    it('shows the dashboard with the statistics', function (): void {
        seedAttack('1 union select password from users');

        $this->get('/parry')
            ->assertOk()
            ->assertSee('Dashboard')
            ->assertSee('SQLI-001')
            ->assertSee('203.0.113.7')
            ->assertSee('Mode block');
    });

    it('links the dashboard to the filtered incidents', function (): void {
        seedAttack('1 union select password from users', '203.0.113.1');

        $link = static fn (array $query): string => 'href="'.e(route('parry.incidents', $query)).'"';

        $this->get('/parry?period=7d')->assertOk()
            ->assertSee($link(['category' => 'sqli', 'period' => '7d']), false)
            ->assertSee($link(['q' => '203.0.113.1', 'period' => '7d']), false)
            ->assertSee($link(['q' => 'SQLI-001', 'period' => '7d']), false)
            // Latest incidents: not limited to the period.
            ->assertSee($link(['q' => '203.0.113.1']), false)
            ->assertSee($link(['q' => 'SQLI-001']), false);

        // Lists redrawn in JavaScript use the same links.
        $this->getJson('/parry/api/stats?period=1h')
            ->assertJsonPath('categories.0.url', route('parry.incidents', ['category' => 'sqli', 'period' => '1h']))
            ->assertJsonPath('topIps.0.url', route('parry.incidents', ['q' => '203.0.113.1', 'period' => '1h']));
    });

    it('does not mix up IPs that start alike when filtering', function (): void {
        seedAttack('1 union select password from users', '203.0.113.1');
        seedAttack('<script>alert(1)</script>', '203.0.113.10');

        expect(array_column(app(Statistics::class)->recent(10, ['q' => '203.0.113.1']), 'ip'))->toBe(['203.0.113.1'])
            ->and(app(Statistics::class)->recent(10, ['q' => '203.0.113']))->toHaveCount(2);
    });

    it('names each page for its script and the navigation', function (string $uri, string $page): void {
        $this->get($uri)->assertOk()->assertSee('data-page="'.$page.'"', false)->assertSee('aria-current="page"', false);
    })->with([['/parry', 'dashboard'], ['/parry/incidents', 'incidents'], ['/parry/top', 'top'], ['/parry/ip', 'ip'], ['/parry/logs', 'logs'], ['/parry/config', 'config'], ['/parry/tester', 'tester']]);

    it('escapes logged XSS payloads on every page', function (string $uri): void {
        seedAttack('<script>alert(document.domain)</script>');

        $html = (string) $this->get($uri)->assertOk()->getContent();

        expect($html)->not->toContain('<script>alert(document.domain)</script>')
            ->and($html)->not->toContain('<img src=x onerror=alert(2)>');
    })->with(['/parry', '/parry/incidents', '/parry/logs']);

    it('lists, filters and shows incidents', function (): void {
        seedAttack('1 union select password from users', '203.0.113.1');
        seedAttack('<script>alert(1)</script>', '203.0.113.2');

        $incident = app(Statistics::class)->recent(1)[0];

        $this->get('/parry/incidents?category=xss')->assertOk()->assertSee('203.0.113.2')->assertDontSee('203.0.113.1');
        $this->get('/parry/incidents?q=203.0.113.1')->assertOk()->assertSee('SQLI-001');
        $this->get('/parry/incidents?id='.$incident['incident_id'])->assertOk()->assertSee($incident['incident_id']);
        $this->get('/parry/incidents?action=banned')->assertOk()->assertSee('No incident');

        // Details: a dialog, open only when an incident is requested.
        expect($this->get('/parry/incidents')->getContent())->toMatch('/<dialog (?![^>]* open)[^>]*>/')
            ->and($this->get('/parry/incidents?id='.$incident['incident_id'])->getContent())->toMatch('/<dialog [^>]* open\s*>/');
    });

    it('shows the tops, the configuration and the logs', function (): void {
        seedAttack('1 union select password from users');

        $this->get('/parry/top?period=7d')->assertOk()->assertSee('/recherche')->assertSee('SQLI-001');
        $this->get('/parry/config')->assertOk()->assertSee('SQLI-001')->assertSee('UNION SELECT')->assertSee('critical');
        $this->get('/parry/logs')->assertOk()->assertSee('blocked')->assertSee('parry-');
    });
});

describe('API', function (): void {
    it('returns the statistics in the dashboard format', function (): void {
        seedAttack('1 union select password from users');

        $this->getJson('/parry/api/stats?period=7j')
            ->assertOk()
            ->assertJsonStructure(['period', 'label', 'unit', 'requests', 'reqDelta', 'detTotal', 'detDelta', 'blkTotal', 'blkDelta', 'blkRate', 'bans', 'bars' => [['det', 'blk', 'label']], 'categories', 'topIps', 'topRules'])
            ->assertJsonPath('period', '7d')
            ->assertJsonPath('detTotal', '1')
            ->assertJsonCount(7, 'bars');
    });

    it('exports incidents as JSON', function (): void {
        seedAttack('1 union select password from users');

        $response = $this->get('/parry/api/incidents')->assertOk();

        expect((string) $response->headers->get('Content-Disposition'))->toContain('attachment')
            ->and($response->json('0.action'))->toBe('blocked');
    });

    it('analyzes a payload without logging or counting anything', function (): void {
        $this->postJson('/parry/api/test', ['payload' => "1' UNION SELECT a FROM b--", 'target' => 'query', 'paranoia' => 1])
            ->assertOk()
            ->assertJsonPath('verdict', 'blocked')
            ->assertJsonPath('matches.0.rule', 'SQLI-001')
            ->assertJsonStructure(['steps' => [['label', 'value']]]);

        $this->postJson('/parry/tester', ['payload' => 'curl/8.0', 'target' => 'header', 'paranoia' => 2])
            ->assertOk()
            ->assertJsonPath('matches.0.rule', 'SCAN-005');

        $this->postJson('/parry/tester', ['payload' => "Aujourd'hui, l'équipe", 'target' => 'body'])
            ->assertOk()
            ->assertJsonPath('verdict', 'allowed')
            ->assertJsonPath('matches', []);

        expect(app(Statistics::class)->recent(10))->toBe([])
            ->and(app(Statistics::class)->summary(Period::Day)['current']['detected'])->toBe(0)
            ->and(glob(sys_get_temp_dir().'/parry-admin-tests/*') ?: [])->toBe([]);
    });

    it('shows the tester result without JavaScript', function (): void {
        $this->post('/parry/tester', ['payload' => '<script>alert(1)</script>', 'target' => 'body'])
            ->assertOk()
            ->assertSee('Would be blocked')
            ->assertSee('XSS-001')
            ->assertDontSee('<script>alert(1)</script>', false);
    });
});

describe('IP actions', function (): void {
    it('bans, allows and unbans an IP', function (): void {
        $this->post('/parry/ip/ban', ['ip' => '192.0.2.50', 'duration' => '1h', 'reason' => 'Scans'])
            ->assertRedirect('/parry/ip')
            ->assertSessionHas('parry_status');

        $state = app(BanManager::class)->state('192.0.2.50');
        expect($state?->isBan())->toBeTrue()
            ->and($state?->remainingSeconds())->toBeBetween(3599, 3600)
            ->and($state?->by)->toBe('admin');

        $this->get('/parry/ip')->assertOk()->assertSee('192.0.2.50')->assertSee('Scans');

        $this->postJson('/parry/ip/unban', ['ip' => '192.0.2.50'])->assertOk()->assertJsonPath('ok', true);
        expect(app(BanManager::class)->state('192.0.2.50'))->toBeNull();

        $this->postJson('/parry/ip/allow', ['ip' => '2001:db8::9', 'duration' => '24h'])->assertOk();
        expect(app(BanManager::class)->state('2001:db8::9')?->type)->toBe(IpState::ALLOW);

        $actions = array_map(static fn (string $l): string => json_decode($l, true)['action'], array_merge(...array_map(static fn ($f) => file($f, FILE_IGNORE_NEW_LINES) ?: [], glob(sys_get_temp_dir().'/parry-admin-tests/*') ?: [])));
        expect($actions)->toBe(['banned', 'unbanned']);
    });

    it('rejects CIDR ranges and invalid IPs', function (): void {
        $this->postJson('/parry/ip/ban', ['ip' => '10.0.0.0/8'])->assertStatus(422)->assertJsonPath('ok', false);
        $this->postJson('/parry/ip/ban', ['ip' => 'not-an-ip'])->assertStatus(422);
        $this->post('/parry/ip/ban', ['ip' => '<script>'])->assertRedirect('/parry/ip')->assertSessionHas('parry_status_ok', false);

        expect(app(BanManager::class)->active())->toBe([]);
    });
});

describe('journaux', function (): void {
    it('only downloads known log files', function (): void {
        seedAttack('1 union select password from users');
        $name = basename((string) (glob(sys_get_temp_dir().'/parry-admin-tests/parry*.log') ?: [''])[0]);

        $this->get('/parry/logs/download?file='.$name)->assertOk()->assertDownload($name);
        $this->get('/parry/logs/download?file=../../../../etc/passwd')->assertNotFound();
        $this->get('/parry/logs/download?file=laravel.log')->assertNotFound();
    });

    it('filters by level and by text', function (): void {
        $this->parry(['mode' => 'detect']);
        seedAttack('1 union select password from users', '203.0.113.30');
        $this->parry(['mode' => 'block']);
        seedAttack('<script>alert(1)</script>', '203.0.113.31');

        $this->get('/parry/logs?level=warning')->assertOk()->assertSee('203.0.113.30')->assertDontSee('203.0.113.31');
        $this->get('/parry/logs?q=203.0.113.31')->assertOk()->assertSee('203.0.113.31')->assertDontSee('203.0.113.30');
    });

    it('links the incident id, the IP and the rules of a line', function (): void {
        seedAttack('1 union select password from users', '203.0.113.30');
        app(Statistics::class)->clear(); // The details come from the log line, not from the cache.
        $file = basename((string) (glob(sys_get_temp_dir().'/parry-admin-tests/parry*.log') ?: [''])[0]);
        $event = json_decode((string) strtok((string) file_get_contents(sys_get_temp_dir().'/parry-admin-tests/'.$file), "\n"), true);
        $id = $event['incident_id'];
        $link = static fn (array $query): string => 'href="'.e(route('parry.logs', $query)).'"';

        $this->get('/parry/logs')->assertOk()
            ->assertSee($link(['file' => $file, 'id' => $id]).' data-incident="0"', false)
            ->assertSee($link(['q' => '203.0.113.30', 'file' => $file]), false)
            ->assertSee($link(['q' => 'SQLI-001', 'file' => $file]), false)
            ->assertDontSee($link(['q' => 'sqli', 'file' => $file]), false);

        expect($this->get('/parry/logs')->getContent())->toMatch('/<dialog (?![^>]* open)[^>]*>/')
            ->and($this->get('/parry/logs?id='.$id)->getContent())->toMatch('/<dialog [^>]* open\s*>/');
    });

    it('never links a value forged in a payload', function (): void {
        $segments = LogLine::segments(['ip' => '203.0.113.30', 'rules' => ['XSS-001'], 'matches' => [
            ['rule' => 'XSS-001', 'excerpt' => "\n    \"ip\": \"6.6.6.6\",\n"],
        ]]);
        $links = array_values(array_filter($segments, static fn (array $s): bool => $s['type'] !== 'text'));

        expect(array_column($links, 'text'))->toBe(['203.0.113.30', 'XSS-001', 'XSS-001']);
    });

    it('matches a complete IP exactly', function (): void {
        seedAttack('1 union select password from users', '203.0.113.3');
        seedAttack('1 union select password from users', '203.0.113.30');

        $this->get('/parry/logs?q=203.0.113.3')->assertOk()->assertSee('203.0.113.3')->assertDontSee('203.0.113.30');
    });
});

describe('assets', function (): void {
    it('serves assets with the right type, a fingerprint and caching', function (string $file, string $type): void {
        $hash = AssetController::hash($file);

        $response = $this->get('/parry/assets/'.$file.'?v='.$hash)->assertOk();

        expect($response->headers->get('Content-Type'))->toStartWith($type)
            ->and((string) $response->headers->get('Cache-Control'))->toContain('immutable')
            ->and($response->headers->get('ETag'))->toBe('"'.$hash.'"');

        $this->get('/parry/assets/'.$file, ['If-None-Match' => '"'.$hash.'"'])->assertStatus(304);
    })->with([['parry.css', 'text/css'], ['parry.js', 'text/javascript'], ['favicon.svg', 'image/svg+xml']]);

    it('rejects any other file', function (): void {
        $this->get('/parry/assets/..%2F..%2Fcomposer.json')->assertNotFound();
        $this->get('/parry/assets/mock-data.js')->assertNotFound();
    });
});
