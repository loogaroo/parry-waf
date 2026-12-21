#!/usr/bin/env php
<?php

/*
 * Parry overhead benchmark.
 *
 * Measures the time spent in ParryMiddleware::handle() ($next does
 * nothing: only the WAF overhead is measured) over several scenarios, and
 * separately the time of terminate() (logging and statistics, run after
 * the response has been sent).
 *
 * Usage (inside Sail):
 *   vendor/bin/sail php benchmarks/run.php
 *   vendor/bin/sail php benchmarks/run.php --iterations=10000 --store=array,file,redis,database
 *   vendor/bin/sail php benchmarks/run.php --scenario=form --json
 */

declare(strict_types=1);

use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Support\Facades\Schema;
use Loogaroo\Parry\Http\Middleware\ParryMiddleware;
use Loogaroo\Parry\Ip\BanManager;
use Loogaroo\Parry\ParryServiceProvider;
use Orchestra\Testbench\Foundation\Application;

require __DIR__.'/../vendor/autoload.php';

$options = getopt('', ['iterations::', 'warmup::', 'store::', 'scenario::', 'json']);
$iterations = max(100, (int) ($options['iterations'] ?? 5000));
$warmup = max(0, (int) ($options['warmup'] ?? 300));
$stores = array_filter(explode(',', (string) ($options['store'] ?? 'array,file,redis')));
$only = isset($options['scenario']) ? explode(',', (string) $options['scenario']) : null;
$json = isset($options['json']);

$userAgent = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36';
$server = static fn (string $ip, array $extra = []): array => [
    'REMOTE_ADDR' => $ip,
    'HTTP_USER_AGENT' => $userAgent,
    'HTTP_REFERER' => 'https://www.exemple.fr/contact',
    'HTTP_ACCEPT_LANGUAGE' => 'fr-FR,fr;q=0.9',
] + $extra;
$cookies = [
    'XSRF-TOKEN' => 'eyJpdiI6IlZ0b2lOd0hHT2c9PSIsInZhbHVlIjoiN2Y2ZGE4YmM5ZTFmIiwibWFjIjoiYTFiMmMzIn0%3D',
    'laravel_session' => 'eyJpdiI6InFhcjNQWmFhIiwidmFsdWUiOiJYWVpBQkMiLCJtYWMiOiJkZWYifQ%3D%3D',
];

// Reference form: 20 typical fields of a French application (French data on purpose).
$form = [
    '_token' => 'h7Gk2LmQ9vX3nP0sT6wY8zA1bC4dE5fG6hJ7kL8m',
    'civilite' => 'Mme',
    'prenom' => 'Zoé',
    'nom' => "D'Aubigné",
    'email' => 'zoe.daubigne@exemple.fr',
    'telephone' => '06 12 34 56 78',
    'adresse' => '12, rue de la Paix',
    'code_postal' => '75002',
    'ville' => 'Paris',
    'societe' => 'Les Ateliers du Bois & Cie',
    'fonction' => 'Responsable des achats',
    'site' => 'https://www.ateliers-du-bois.fr/catalogue?categorie=chaises',
    'budget' => '1 234,56 €',
    'date_souhaitee' => '2026-05-12',
    'sujet' => "Demande de devis pour l'aménagement d'une salle",
    'message' => "Bonjour,\n\nAujourd'hui, notre équipe sélectionne les fournisseurs pour l'aménagement de notre nouvelle salle de réunion (35 m²).\nPourriez-vous nous envoyer un devis pour 12 chaises en chêne et 2 tables ?\n\nMerci d'avance, et bonne journée !\nZoé",
    'source' => 'Recherche Google',
    'newsletter' => '1',
    'cgu' => 'on',
    'reference' => 'DEV-2026-0042',
];

$scenarios = [
    'form' => [
        'label' => '20-field form (POST, clean)',
        'request' => static fn (string $ip): Request => Request::create('/contact', 'POST', $form, $cookies, [], $server($ip, ['CONTENT_TYPE' => 'application/x-www-form-urlencoded'])),
    ],
    'get' => [
        'label' => 'Simple page (GET, short query)',
        'request' => static fn (string $ip): Request => Request::create('/produits/chaise-en-chene?page=2&tri=prix', 'GET', [], $cookies, [], $server($ip)),
    ],
    'json' => [
        'label' => 'JSON API (POST, nested object)',
        'request' => static fn (string $ip): Request => Request::create('/api/commandes', 'POST', [], [], [], $server($ip, ['CONTENT_TYPE' => 'application/json', 'HTTP_ACCEPT' => 'application/json']), (string) json_encode([
            'client' => ['nom' => 'Dupont', 'email' => 'jean.dupont@exemple.fr'],
            'lignes' => [['ref' => 'CH-12', 'qte' => 12, 'prix' => 89.9], ['ref' => 'TB-02', 'qte' => 2, 'prix' => 459.0]],
            'note' => "Livraison après 18 h, merci d'appeler avant.",
        ])),
    ],
    'attack' => [
        'label' => 'SQLi attack (blocked)',
        'request' => static fn (string $ip): Request => Request::create('/recherche?q='.rawurlencode("1' UNION SELECT username, password FROM users--"), 'GET', [], $cookies, [], $server($ip)),
    ],
    'banned' => [
        'label' => 'Banned IP (refused without inspection)',
        'request' => static fn (string $ip): Request => Request::create('/contact', 'POST', $form, $cookies, [], $server('203.0.113.66')),
    ],
];

if ($only !== null) {
    $scenarios = array_intersect_key($scenarios, array_flip($only));
}

$results = [];

foreach ($stores as $store) {
    $app = Application::create(options: ['extra' => ['providers' => [ParryServiceProvider::class], 'dont-discover' => ['*']]]);

    // Configuration applied before any Parry service is resolved.
    $app['config']->set('cache.default', $store);
    $app['config']->set('app.timezone', 'Europe/Paris');
    $app['config']->set('logging.channels.parry.path', sys_get_temp_dir().'/parry-bench/parry.log');
    $app['config']->set('parry.mode', 'block');

    // Settings may have been read at boot (admin routes): read them again.
    foreach (ParryServiceProvider::SINGLETONS as $abstract) {
        $app->forgetInstance($abstract);
    }

    if ($store === 'database') {
        Schema::create('cache', static function ($table): void {
            $table->string('key')->primary();
            $table->mediumText('value');
            $table->integer('expiration');
        });
        Schema::create('cache_locks', static function ($table): void {
            $table->string('key')->primary();
            $table->string('owner');
            $table->integer('expiration');
        });
    }

    try {
        $app['cache']->store($store)->flush();
    } catch (Throwable $e) {
        fwrite(STDERR, "Store [{$store}] indisponible : {$e->getMessage()}\n");

        continue;
    }

    $app->make(BanManager::class)->ban('203.0.113.66', 600, 'benchmark');

    /** @var ParryMiddleware $middleware */
    $middleware = $app->make(ParryMiddleware::class);
    $next = static fn (Request $request): Response => new Response('ok');

    foreach ($scenarios as $name => $scenario) {
        $handle = [];
        $terminate = [];
        $statuses = [];

        for ($i = -$warmup; $i < $iterations; $i++) {
            // Different IP on each iteration: no auto-ban during the attack scenario.
            $ip = sprintf('10.%d.%d.%d', ($i >> 16) & 255, ($i >> 8) & 255, $i & 255);
            $request = ($scenario['request'])($ip);

            $t0 = hrtime(true);
            $response = $middleware->handle($request, $next);
            $t1 = hrtime(true);
            $middleware->terminate($request, $response);
            $t2 = hrtime(true);

            if ($i >= 0) {
                $handle[] = ($t1 - $t0) / 1e3;
                $terminate[] = ($t2 - $t1) / 1e3;
                $statuses[$response->getStatusCode()] = ($statuses[$response->getStatusCode()] ?? 0) + 1;
            }
        }

        $results[] = [
            'store' => $store,
            'scenario' => $name,
            'label' => $scenario['label'],
            'status' => implode(',', array_keys($statuses)),
            'handle' => summarize($handle),
            'terminate' => summarize($terminate),
        ];
    }

    $app->flush();
}

/**
 * @param  list<float>  $samples  Durations in microseconds.
 * @return array{p50: float, p95: float, p99: float, mean: float}
 */
function summarize(array $samples): array
{
    sort($samples);
    $n = count($samples);
    $at = static fn (float $q): float => $samples[min($n - 1, (int) floor($q * $n))];

    return ['p50' => $at(0.50), 'p95' => $at(0.95), 'p99' => $at(0.99), 'mean' => array_sum($samples) / max(1, $n)];
}

if ($json) {
    echo json_encode(['php' => PHP_VERSION, 'iterations' => $iterations, 'results' => $results], JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE), "\n";
    exit(0);
}

$ms = static fn (float $us): string => str_pad(number_format($us / 1000, 3, ',', ' ').' ms', 10, ' ', STR_PAD_LEFT);

printf("Parry — overhead benchmark (PHP %s, %s, %d iterations, opcache %s, JIT %s)\n\n",
    PHP_VERSION, php_uname('m'), $iterations,
    ini_get('opcache.enable_cli') ? 'on' : 'off',
    (function_exists('opcache_get_status') && (opcache_get_status(false)['jit']['on'] ?? false)) ? 'on' : 'off',
);
printf("%-9s %-38s %-6s %s %s %s   %s\n", 'Store', 'Scenario', 'HTTP', str_pad('p50', 10, ' ', STR_PAD_LEFT), str_pad('p95', 10, ' ', STR_PAD_LEFT), str_pad('p99', 10, ' ', STR_PAD_LEFT), 'terminate p95');
echo str_repeat('-', 108), "\n";

foreach ($results as $r) {
    printf("%-9s %-38s %-6s %s %s %s   %s\n",
        $r['store'], $r['label'], $r['status'],
        $ms($r['handle']['p50']), $ms($r['handle']['p95']), $ms($r['handle']['p99']),
        $ms($r['terminate']['p95']),
    );
}

echo "\nhandle() = overhead on the response time; terminate() = logging and statistics, after the response is sent.\n";
