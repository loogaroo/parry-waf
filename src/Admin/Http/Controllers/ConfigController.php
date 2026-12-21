<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Admin\Http\Controllers;

use Illuminate\Contracts\View\Factory as ViewFactory;
use Illuminate\Contracts\View\View;
use Illuminate\Http\Request;
use Loogaroo\Parry\Admin\Support\RuleGuide;
use Loogaroo\Parry\Engine\RuleSet;
use Loogaroo\Parry\Ip\IpMatcher;
use Loogaroo\Parry\Settings;
use Loogaroo\Parry\Stats\Contracts\StatsRepository;
use Loogaroo\Parry\Stats\RedisStatsRepository;
use Loogaroo\Parry\Support\ParryCache;

/**
 * Effective configuration, read-only (no secret is shown).
 */
final class ConfigController extends AdminController
{
    public function __construct(
        Settings $settings,
        ViewFactory $views,
        ParryCache $cache,
        private readonly RuleSet $rules,
        private readonly StatsRepository $stats,
    ) {
        parent::__construct($settings, $views, $cache);
    }

    public function __invoke(Request $request): View
    {
        $catalog = $this->rules->catalog();
        $enabled = \count(array_filter($catalog, static fn (array $e): bool => $e['enabled']));
        $guide = array_map(fn (array $e): array => RuleGuide::explain($e['signature'], $e['category'], $e['enabled'], $this->settings), $catalog);
        $selected = array_search($request->query('rule'), array_column($guide, 'id'), true);
        $logPath = config('logging.channels.'.$this->settings->logChannel.'.path');

        return $this->page('parry::admin.config', 'config', 'Configuration', [
            'catalog' => $catalog,
            'guide' => $guide,
            'selected' => \is_int($selected) ? $selected : null,
            'enabledCount' => $enabled,
            'cacheDriver' => $this->cache->driver(),
            'statsStrategy' => $this->stats instanceof RedisStatsRepository ? 'Redis (hashes, sorted sets, pipeline)' : 'Generic (Cache API)',
            'logPath' => \is_string($logPath) ? $logPath : null,
            'invalidIps' => [...(new IpMatcher($this->settings->allowlist))->invalidEntries(), ...(new IpMatcher($this->settings->blocklist))->invalidEntries()],
            'middlewareRegistered' => $this->settings->autoRegister,
        ]);
    }
}
