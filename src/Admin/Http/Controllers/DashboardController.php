<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Admin\Http\Controllers;

use Illuminate\Contracts\View\Factory as ViewFactory;
use Illuminate\Contracts\View\View;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Loogaroo\Parry\Admin\Support\Dashboard;
use Loogaroo\Parry\Admin\Support\IncidentPresenter;
use Loogaroo\Parry\Settings;
use Loogaroo\Parry\Stats\Period;
use Loogaroo\Parry\Stats\Statistics;
use Loogaroo\Parry\Support\ParryCache;

/**
 * Dashboard and JSON statistics endpoint.
 */
final class DashboardController extends AdminController
{
    public function __construct(
        Settings $settings,
        ViewFactory $views,
        ParryCache $cache,
        private readonly Dashboard $dashboard,
        private readonly Statistics $statistics,
        private readonly IncidentPresenter $presenter,
    ) {
        parent::__construct($settings, $views, $cache);
    }

    public function __invoke(Request $request): View
    {
        $period = Period::fromInput($request->query('period'));
        $stats = $this->dashboard->data($period);

        return $this->page('parry::admin.dashboard', 'dashboard', 'Dashboard', [
            'period' => $period,
            'stats' => $stats,
            'geometry' => Dashboard::geometry($stats['bars']),
            'recent' => array_map($this->presenter->present(...), $this->statistics->recent(6)),
        ]);
    }

    public function stats(Request $request): JsonResponse
    {
        return new JsonResponse($this->dashboard->data(Period::fromInput($request->query('period'))));
    }
}
