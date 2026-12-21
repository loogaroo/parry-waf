<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Admin\Http\Controllers;

use Illuminate\Contracts\View\Factory as ViewFactory;
use Illuminate\Contracts\View\View;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Carbon;
use Loogaroo\Parry\Admin\Support\IncidentPresenter;
use Loogaroo\Parry\Engine\Category;
use Loogaroo\Parry\Settings;
use Loogaroo\Parry\Stats\Period;
use Loogaroo\Parry\Stats\Statistics;
use Loogaroo\Parry\Support\ParryCache;

/**
 * Recent incidents: filterable list, details and JSON export.
 */
final class IncidentsController extends AdminController
{
    private const PER_PAGE = 25;

    private const ACTIONS = ['blocked' => 'Blocked', 'detected' => 'Logged', 'banned' => 'IP banned', 'rate_limited' => 'Rate limited', 'error' => 'Error'];

    public function __construct(
        Settings $settings,
        ViewFactory $views,
        ParryCache $cache,
        private readonly Statistics $statistics,
        private readonly IncidentPresenter $presenter,
    ) {
        parent::__construct($settings, $views, $cache);
    }

    public function index(Request $request): View
    {
        $filters = $this->filters($request);
        $events = $this->statistics->recent($this->settings->recentSize, $filters['query']);
        $total = \count($events);
        $pages = max(1, (int) ceil($total / self::PER_PAGE));
        $page = min($pages, max(1, (int) $request->query('page', '1')));
        $slice = \array_slice($events, ($page - 1) * self::PER_PAGE, self::PER_PAGE);
        $incidents = array_map($this->presenter->present(...), $slice);

        $selected = 0;
        $wanted = $request->query('id');
        foreach ($incidents as $i => $incident) {
            if ($incident['id'] === $wanted) {
                $selected = $i;
            }
        }

        // Requested incident missing from the current page: looked up in the whole buffer.
        if (\is_string($wanted) && $wanted !== '' && ($incidents[$selected]['id'] ?? null) !== $wanted) {
            $event = $this->statistics->incident($wanted);
            if ($event !== null) {
                array_unshift($incidents, $this->presenter->present($event));
                $selected = 0;
            }
        }

        return $this->page('parry::admin.incidents', 'incidents', 'Incidents', [
            'incidents' => $incidents,
            'open' => \is_string($wanted) && $wanted !== '' && ($incidents[$selected]['id'] ?? null) === $wanted,
            'selected' => $selected,
            'filters' => $filters['input'],
            'total' => $total,
            'pageNumber' => $page,
            'pages' => $pages,
            'perPage' => self::PER_PAGE,
            'actions' => self::ACTIONS,
            'categories' => array_combine(
                array_map(static fn (Category $c): string => $c->value, Category::cases()),
                array_map(static fn (Category $c): string => $c->label(), Category::cases()),
            ),
        ]);
    }

    public function export(Request $request): JsonResponse
    {
        $events = $this->statistics->recent($this->settings->recentSize, $this->filters($request)['query']);

        return (new JsonResponse($events, 200, [], JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES))
            ->header('Content-Disposition', 'attachment; filename="parry-incidents-'.Carbon::now()->format('Ymd-His').'.json"');
    }

    /**
     * @return array{input: array{period: string, action: string, category: string, q: string}, query: array{action: string|null, category: string|null, q: string|null, since: int|null}}
     */
    private function filters(Request $request): array
    {
        $periodInput = $request->query('period');
        $period = \is_string($periodInput) && $periodInput !== '' ? Period::fromInput($periodInput) : null;
        $action = $request->query('action');
        $action = \is_string($action) && isset(self::ACTIONS[$action]) ? $action : '';
        $category = $request->query('category');
        $category = \is_string($category) && Category::tryFrom($category) !== null ? $category : '';
        $q = $request->query('q');
        $q = \is_string($q) ? mb_substr(trim($q), 0, 200) : '';

        $since = $period === null ? null : match ($period) {
            Period::Hour => Carbon::now()->subHour()->getTimestamp(),
            Period::Day => Carbon::now()->subDay()->getTimestamp(),
            Period::Week => Carbon::now()->subDays(7)->getTimestamp(),
            Period::Month => Carbon::now()->subDays(30)->getTimestamp(),
        };

        return [
            'input' => ['period' => $period === null ? '' : $period->value, 'action' => $action, 'category' => $category, 'q' => $q],
            'query' => ['action' => $action ?: null, 'category' => $category ?: null, 'q' => $q ?: null, 'since' => $since],
        ];
    }
}
