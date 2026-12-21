<?php

declare(strict_types=1);

namespace Workbench\App\Console;

use Illuminate\Console\Command;
use Illuminate\Http\Request;
use Illuminate\Support\Carbon;
use Loogaroo\Parry\Engine\Firewall;
use Loogaroo\Parry\Ip\BanManager;
use Loogaroo\Parry\Reporting\IncidentReporter;
use Loogaroo\Parry\Stats\Statistics;

/**
 * Generates demo incidents (test corpus) spread over the last
 * 24 hours, for the admin preview.
 */
final class DemoSeedCommand extends Command
{
    protected $signature = 'parry:demo-seed {--count=300}';

    protected $description = 'Generates demo incidents for the admin (workbench).';

    public function handle(Firewall $firewall, IncidentReporter $reporter, Statistics $statistics, BanManager $bans): int
    {
        $corpus = require __DIR__.'/../../../tests/Fixtures/attacks.php';
        $payloads = [];
        foreach ($corpus as $entries) {
            foreach ($entries as $entry) {
                $payloads[] = \is_string($entry) ? ['payload' => $entry] : $entry;
            }
        }

        $ips = ['203.0.113.47', '198.51.100.23', '192.0.2.188', '2001:db8:4f2::17', '203.0.113.9', '198.51.100.77', '192.0.2.54'];
        $now = Carbon::now();
        $count = (int) $this->option('count');

        for ($i = 0; $i < $count; $i++) {
            Carbon::setTestNow($now->copy()->subMinutes(random_int(0, 24 * 60)));
            $case = $payloads[array_rand($payloads)];
            $ip = $ips[array_rand($ips)];
            $server = ['REMOTE_ADDR' => $ip, 'HTTP_USER_AGENT' => 'Mozilla/5.0 (X11; Linux x86_64) Firefox/125.0'];

            $request = match ($case['via'] ?? 'body') {
                'path' => Request::create($case['payload'], 'GET', [], [], [], $server),
                'ua' => Request::create('/', 'GET', [], [], [], ['HTTP_USER_AGENT' => $case['payload']] + $server),
                'raw' => Request::create('/import', 'POST', [], [], [], $server + ['CONTENT_TYPE' => 'application/xml'], $case['payload']),
                default => Request::create('/recherche', 'POST', ['q' => $case['payload']], [], [], $server),
            };

            $verdict = $firewall->process($request);
            if ($verdict !== null) {
                $reporter->report($request, $verdict);
            }

            if (random_int(1, 10) <= 3) {
                $statistics->recordSample();
            }
        }

        Carbon::setTestNow();
        $bans->allow('198.51.100.5', 120, 'Security audit', 'console');

        $this->info("{$count} demo requests processed.");

        return self::SUCCESS;
    }
}
