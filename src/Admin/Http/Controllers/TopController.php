<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Admin\Http\Controllers;

use Illuminate\Contracts\View\Factory as ViewFactory;
use Illuminate\Contracts\View\View;
use Illuminate\Http\Request;
use Loogaroo\Parry\Admin\Support\Dashboard;
use Loogaroo\Parry\Settings;
use Loogaroo\Parry\Stats\Contracts\StatsRepository;
use Loogaroo\Parry\Stats\Period;
use Loogaroo\Parry\Stats\RedisStatsRepository;
use Loogaroo\Parry\Support\ParryCache;

/**
 * Most targeted IPs, rules and paths.
 */
final class TopController extends AdminController
{
    private const LIMIT = 20;

    public function __construct(
        Settings $settings,
        ViewFactory $views,
        ParryCache $cache,
        private readonly Dashboard $dashboard,
        private readonly StatsRepository $stats,
    ) {
        parent::__construct($settings, $views, $cache);
    }

    public function __invoke(Request $request): View
    {
        $period = Period::fromInput($request->query('period'));

        return $this->page('parry::admin.top', 'top', 'Top', [
            'period' => $period,
            'topIps' => $this->dashboard->topIps($period, self::LIMIT),
            'topRules' => $this->dashboard->topRules($period, self::LIMIT),
            'topPaths' => $this->dashboard->topPaths($period, self::LIMIT),
            'limit' => self::LIMIT,
            'generic' => ! $this->stats instanceof RedisStatsRepository,
        ]);
    }
}
