#!/usr/bin/env php
<?php

/*
 * WAF Comparison Project benchmark (open-appsec).
 *
 * Replays its recorded legitimate traffic (about one million requests from
 * real websites) and its attacks against the rules. Requests are rebuilt as
 * PHP would receive them and inspected in this process: no HTTP server, no
 * auto-ban, no flood protection, no log. See WCP.md.
 *
 * Usage:
 *   php benchmarks/wcp.php --download           # 1.2 GB, once, into build/wcp/
 *   php benchmarks/wcp.php                      # paranoia level 1
 *   php benchmarks/wcp.php --paranoia=2 --workers=8
 *   php benchmarks/wcp.php --only=malicious --samples=50
 *
 * The archives hold recorded traffic (cookies, tokens): keep them, and the
 * samples of the report, out of the repository.
 */

declare(strict_types=1);

use Illuminate\Http\Request;
use Loogaroo\Parry\Engine\Firewall;
use Loogaroo\Parry\Engine\RuleSet;
use Loogaroo\Parry\ParryServiceProvider;
use Orchestra\Testbench\Foundation\Application;
use Symfony\Component\HttpFoundation\File\UploadedFile;
use Symfony\Component\HttpFoundation\Request as SymfonyRequest;

require __DIR__.'/../vendor/autoload.php';

const SOURCE = 'https://downloads.openappsec.io/waf-comparison-project/';
const SETS = ['malicious', 'legitimate'];

$options = getopt('', ['data::', 'download', 'paranoia::', 'workers::', 'only::', 'samples::', 'output::']);
$data = rtrim((string) ($options['data'] ?? __DIR__.'/../build/wcp'), '/');
$paranoia = max(1, min(4, (int) ($options['paranoia'] ?? 1)));
$workers = max(1, (int) ($options['workers'] ?? 8));
$samples = max(0, (int) ($options['samples'] ?? 20));
$output = (string) ($options['output'] ?? __DIR__."/../build/wcp/report-pl{$paranoia}.json");
$sets = isset($options['only']) ? array_intersect(SETS, explode(',', (string) $options['only'])) : SETS;

foreach (['zip', 'pcntl'] as $extension) {
    if (! extension_loaded($extension)) {
        exit("The {$extension} extension is required.\n");
    }
}

if (! is_dir($data)) {
    mkdir($data, 0755, true);
}

foreach ($sets as $set) {
    if (is_file("{$data}/{$set}.zip")) {
        continue;
    }
    if (! isset($options['download'])) {
        exit("{$data}/{$set}.zip is missing: run again with --download (1.2 GB in total).\n");
    }
    echo "Downloading {$set}.zip…\n";
    if (! copy(SOURCE.$set.'.zip', "{$data}/{$set}.zip.part")) {
        exit("Download failed.\n");
    }
    rename("{$data}/{$set}.zip.part", "{$data}/{$set}.zip");
}

// Largest files first, handed out to the workers one by one.
$files = [];
foreach ($sets as $set) {
    $zip = new ZipArchive;
    if ($zip->open("{$data}/{$set}.zip") !== true) {
        exit("{$set}.zip is not readable.\n");
    }
    for ($i = 0; $i < $zip->numFiles; $i++) {
        $stat = $zip->statIndex($i);
        if ($stat !== false && str_ends_with($stat['name'], '.json') && ! str_contains($stat['name'], '__MACOSX')) {
            $files[] = [$set, $stat['name'], $stat['size']];
        }
    }
    $zip->close();
}
usort($files, static fn (array $a, array $b): int => $b[2] <=> $a[2]);

$directory = sys_get_temp_dir().'/parry-wcp-'.getmypid();
mkdir($directory, 0700);
$started = microtime(true);

for ($worker = 0; $worker < $workers; $worker++) {
    $pid = pcntl_fork();
    if ($pid === -1) {
        exit("Unable to start a worker.\n");
    }
    if ($pid === 0) {
        work($data, $files, $directory, $paranoia, $samples);
        exit(0);
    }
}

$failed = false;
while (pcntl_wait($status) > 0) {
    $failed = $failed || ! pcntl_wifexited($status) || pcntl_wexitstatus($status) !== 0;
}

$parts = glob($directory.'/*.json') ?: [];
$totals = [];
foreach ($parts as $part) {
    $result = json_decode((string) file_get_contents($part), true);
    $totals[$result['set']][$result['name']] = $result;
}
array_map('unlink', glob($directory.'/*') ?: []);
rmdir($directory);

if ($failed || count($parts) !== count($files)) {
    exit('Incomplete run: '.count($parts).' of '.count($files)." files processed.\n");
}

report($totals, $paranoia, $output, microtime(true) - $started);

/**
 * Worker: takes files until none is left.
 *
 * @param  list<array{0: string, 1: string, 2: int}>  $files
 */
function work(string $data, array $files, string $directory, int $paranoia, int $samples): void
{
    ini_set('memory_limit', '2G');
    $firewall = firewall($paranoia);

    foreach ($files as $index => [$set, $name]) {
        $lock = @fopen("{$directory}/{$index}.lock", 'x');
        if ($lock === false) {
            continue;
        }
        fclose($lock);

        $zip = new ZipArchive;
        $zip->open("{$data}/{$set}.zip");
        $stream = $zip->getStream($name);
        if ($stream === false) {
            exit(1);
        }

        $result = ['set' => $set, 'name' => basename($name, '.json'), 'total' => 0, 'blocked' => 0, 'detected' => 0, 'skipped' => 0, 'invalid' => 0, 'rules' => [], 'logged' => [], 'samples' => []];

        foreach (entries($stream) as $entry) {
            if ($entry === null) {
                $result['invalid']++;

                continue;
            }

            $result['total']++;
            $request = request($entry);

            // Static files and excluded paths are accepted without inspection.
            if ($firewall->skips($request)) {
                $result['skipped']++;
                $verdict = null;
            } else {
                $verdict = $firewall->inspect($request);
            }

            $blocked = $verdict !== null && $verdict->interrupts();
            $rules = $verdict?->ruleIds() ?? [];
            sort($rules);
            $key = implode('+', $rules);

            if ($blocked) {
                $result['blocked']++;
                $result['rules'][$key] = ($result['rules'][$key] ?? 0) + 1;
            } elseif ($rules !== []) {
                $result['detected']++;
                $result['logged'][$key] = ($result['logged'][$key] ?? 0) + 1;
            }

            // Mistakes only: a blocked legitimate request, an accepted attack.
            $bucket = $set === 'legitimate' ? $key : ($rules === [] ? 'none' : $key);
            if ($blocked === ($set === 'legitimate') && count($result['samples'][$bucket] ?? []) < $samples) {
                $result['samples'][$bucket][] = [
                    'method' => $entry['method'],
                    'url' => mb_strcut((string) $entry['url'], 0, 600),
                    'data' => mb_strcut((string) $entry['data'], 0, 600),
                    'hits' => array_map(static fn ($d): array => [$d->ruleId, $d->target, mb_strcut($d->excerpt, 0, 200)], $verdict->detections ?? []),
                ];
            }
        }

        fclose($stream);
        $zip->close();
        file_put_contents("{$directory}/{$index}.json", json_encode($result, JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE));
    }
}

function firewall(int $paranoia): Firewall
{
    $app = Application::create(options: ['extra' => ['providers' => [ParryServiceProvider::class], 'dont-discover' => ['*']]]);
    $app['config']->set('parry.mode', 'block');
    $app['config']->set('parry.paranoia_level', $paranoia);
    foreach (ParryServiceProvider::SINGLETONS as $abstract) {
        $app->forgetInstance($abstract);
    }

    $firewall = $app->make(Firewall::class);
    $check = $firewall->inspect(request(['method' => 'GET', 'url' => '/?a=<script>alert(1)</script>', 'headers' => [], 'data' => '']));
    if (! $check->interrupts() || $app->make(RuleSet::class)->compiled() === []) {
        fwrite(STDERR, "The firewall does not block: nothing to measure.\n");
        exit(1);
    }

    return $firewall;
}

/**
 * Requests of a file (one large JSON array), one at a time: the largest
 * files exceed 700 MB. The separator cannot appear inside a string, where
 * quotes are escaped. Null for an entry that is not valid JSON.
 *
 * @param  resource  $stream
 * @return Generator<int, array<string, mixed>|null>
 */
function entries($stream): Generator
{
    $separator = ', {"method": "';
    $buffer = '';
    $first = true;

    while (true) {
        $chunk = fread($stream, 1 << 20);
        $end = $chunk === false || $chunk === '';
        $searched = max(0, strlen($buffer) - strlen($separator));
        $buffer .= (string) $chunk;
        $start = 0;

        while (($position = strpos($buffer, $separator, max($start, $searched))) !== false) {
            $item = substr($buffer, $start, $position - $start);
            yield decode($first ? substr($item, 1) : $item);
            $first = false;
            $start = $position + 2;
            $searched = 0;
        }

        $buffer = substr($buffer, $start);

        if ($end) {
            $item = rtrim($buffer);
            $item = substr($item, $first ? 1 : 0, -1);
            if (trim($item) !== '') {
                yield decode($item);
            }

            return;
        }
    }
}

/**
 * @return array<string, mixed>|null
 */
function decode(string $json): ?array
{
    $entry = json_decode($json, true, 64, JSON_INVALID_UTF8_SUBSTITUTE);

    return is_array($entry) && isset($entry['method'], $entry['url']) ? $entry + ['headers' => [], 'data' => ''] : null;
}

/**
 * Rebuilds the request as PHP and Laravel would receive it. Like the
 * original tool, the recorded Host is replaced by the one of the server.
 *
 * @param  array<string, mixed>  $entry
 */
function request(array $entry): Request
{
    $uri = explode('#', (string) $entry['url'], 2)[0];
    $query = explode('?', $uri, 2)[1] ?? '';
    $content = is_string($entry['data']) ? $entry['data'] : (string) json_encode($entry['data']);
    $method = strtoupper((string) $entry['method']);

    $server = [
        'REQUEST_METHOD' => $method,
        'REQUEST_URI' => $uri === '' ? '/' : $uri,
        'QUERY_STRING' => $query,
        'SERVER_PROTOCOL' => 'HTTP/1.1',
        'SERVER_NAME' => 'localhost',
        'SERVER_PORT' => 80,
        'SCRIPT_NAME' => '/index.php',
        'SCRIPT_FILENAME' => '/var/www/public/index.php',
        'REMOTE_ADDR' => '203.0.113.10',
    ];
    $cookies = [];

    foreach ((array) $entry['headers'] as $name => $value) {
        $name = strtolower((string) $name);
        if ($name === '' || $name[0] === ':' || $name === 'host' || $name === 'content-length') {
            continue;
        }
        if ($name === 'cookie') {
            $cookies = cookies((string) $value);
        }
        $key = strtoupper(strtr($name, '-', '_'));
        $server[$key === 'CONTENT_TYPE' ? $key : 'HTTP_'.$key] = (string) $value;
    }
    $server['HTTP_HOST'] = 'localhost';
    if ($content !== '') {
        $server['CONTENT_LENGTH'] = (string) strlen($content);
    }

    $get = $post = $files = [];
    @parse_str($query, $get);

    $type = (string) ($server['CONTENT_TYPE'] ?? '');
    if (stripos($type, 'application/x-www-form-urlencoded') === 0 && in_array($method, ['POST', 'PUT', 'PATCH', 'DELETE'], true)) {
        @parse_str($content, $post);
    } elseif ($method === 'POST' && stripos($type, 'multipart/form-data') === 0) {
        [$post, $files] = multipart($content, $type);
        $content = '';
    }

    return Request::createFromBase(new SymfonyRequest($get, $post, [], $cookies, $files, $server, $content));
}

/**
 * @return array<string, mixed>
 */
function cookies(string $header): array
{
    $pairs = [];
    foreach (explode(';', $header) as $pair) {
        [$name, $value] = explode('=', ltrim($pair), 2) + [1 => ''];
        if ($name !== '' && ! isset($pairs[$name])) {
            $pairs[$name] = rawurlencode(urldecode($name)).'='.rawurlencode(urldecode($value));
        }
    }
    @parse_str(implode('&', $pairs), $cookies);

    return $cookies;
}

/**
 * Fields and file names of a multipart body.
 *
 * @return array{0: array<mixed>, 1: array<string, UploadedFile>}
 */
function multipart(string $content, string $type): array
{
    if (preg_match('/boundary="?([^";,]+)"?/i', $type, $m) !== 1) {
        return [[], []];
    }

    $fields = [];
    $files = [];
    foreach (explode('--'.$m[1], $content) as $part) {
        $sections = preg_split('/\r?\n\r?\n/', ltrim($part, "\r\n"), 2);
        if ($sections === false || count($sections) !== 2
            || preg_match('/^content-disposition:.*?[;\s]name="((?:[^"\\\\]|\\\\.)*)"/im', $sections[0], $name) !== 1) {
            continue;
        }
        if (preg_match('/[;\s]filename="((?:[^"\\\\]|\\\\.)*)"/i', $sections[0], $file) === 1) {
            if ($file[1] !== '') {
                $files[$name[1]] = new UploadedFile(__FILE__, $file[1], null, null, true);
            }
        } else {
            $fields[] = rawurlencode($name[1]).'='.rawurlencode((string) preg_replace('/\r?\n$/', '', $sections[1]));
        }
    }
    @parse_str(implode('&', $fields), $post);

    return [$post, $files];
}

/**
 * @param  array<string, array<string, array<string, mixed>>>  $totals
 */
function report(array $totals, int $paranoia, string $output, float $seconds): void
{
    $summary = ['paranoia' => $paranoia, 'date' => date('Y-m-d')];
    $rates = [];

    foreach ($totals as $set => $files) {
        $sum = ['total' => 0, 'blocked' => 0, 'detected' => 0, 'skipped' => 0, 'invalid' => 0];
        $rules = [];
        foreach ($files as $file) {
            foreach ($sum as $key => $value) {
                $sum[$key] = $value + $file[$key];
            }
            foreach ($file['rules'] as $rule => $count) {
                $rules[$rule] = ($rules[$rule] ?? 0) + $count;
            }
        }
        arsort($rules);
        $summary[$set] = $sum + ['rules' => $rules, 'files' => $files];

        $accepted = $set === 'legitimate';
        $rate = $accepted ? $sum['total'] - $sum['blocked'] : $sum['blocked'];
        $rates[$set] = $rate / max(1, $sum['total']);
        printf("\n%s: %.3f%% %s (%d of %d; %d without inspection; %d detected only; %d unreadable)\n", ucfirst($set), 100 * $rates[$set], $accepted ? 'accepted' : 'blocked', $rate, $sum['total'], $sum['skipped'], $sum['detected'], $sum['invalid']);

        if ($accepted) {
            $inspected = $sum['total'] - $sum['skipped'];
            printf("  False positives: %d, %.3f%% of the %d inspected requests, on %d of %d recordings\n", $sum['blocked'], 100 * $sum['blocked'] / max(1, $inspected), $inspected, count(array_filter($files, static fn (array $f): bool => $f['blocked'] > 0)), count($files));
            foreach (array_slice($rules, 0, 25, true) as $rule => $count) {
                printf("  %7d  %s\n", $count, $rule);
            }
        } else {
            ksort($files);
            foreach ($files as $name => $file) {
                printf("  %-12s %6.2f%%  (%d of %d)\n", $name, 100 * $file['blocked'] / max(1, $file['total']), $file['blocked'], $file['total']);
            }
        }
    }

    if (count($rates) === 2) {
        printf("\nBalanced accuracy: %.3f%%\n", 50 * array_sum($rates));
    }

    if (! is_dir(dirname($output))) {
        mkdir(dirname($output), 0755, true);
    }
    file_put_contents($output, json_encode($summary, JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE));
    printf("\nParanoia %d, %.0f s. Report: %s\n", $paranoia, $seconds, $output);
}
