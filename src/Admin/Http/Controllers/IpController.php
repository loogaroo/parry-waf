<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Admin\Http\Controllers;

use Illuminate\Contracts\View\Factory as ViewFactory;
use Illuminate\Contracts\View\View;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Loogaroo\Parry\Admin\Support\Format;
use Loogaroo\Parry\Ip\BanManager;
use Loogaroo\Parry\Ip\IpMatcher;
use Loogaroo\Parry\Ip\IpState;
use Loogaroo\Parry\Logging\WafLogger;
use Loogaroo\Parry\Settings;
use Loogaroo\Parry\Stats\Statistics;
use Loogaroo\Parry\Support\ParryCache;

/**
 * IPs and bans: active bans, ban / unban, temporary allowance, static
 * lists from the configuration.
 */
final class IpController extends AdminController
{
    private const DURATIONS = ['1h' => 60, '24h' => 1440, '7d' => 10080];

    public function __construct(
        Settings $settings,
        ViewFactory $views,
        ParryCache $cache,
        private readonly BanManager $bans,
        private readonly WafLogger $logger,
        private readonly Statistics $statistics,
    ) {
        parent::__construct($settings, $views, $cache);
    }

    public function index(Request $request): View
    {
        $q = $request->query('q');
        $q = \is_string($q) ? trim($q) : '';

        $bans = $this->bans->active(IpState::BAN);
        $allows = $this->bans->active(IpState::ALLOW);
        $shown = $q === '' ? $bans : array_values(array_filter($bans, static fn (IpState $s): bool => str_contains($s->ip, $q)));

        $multiplier = $this->settings->banMultiplier;

        return $this->page('parry::admin.ip', 'ip', 'IPs and bans', [
            'q' => $q,
            'bans' => array_map(fn (IpState $s): array => [
                'ip' => $s->ip,
                'by' => match (true) {
                    $s->by === 'auto' => 'Auto-ban',
                    str_starts_with($s->by, 'admin') => 'Manual · admin'.(str_contains($s->by, ':') ? ' '.substr($s->by, (int) strpos($s->by, ':') + 1) : ''),
                    $s->by === 'console' => 'Manual · console',
                    default => 'Manual',
                },
                'reason' => $s->reason,
                'level' => $s->by !== 'auto' ? '—' : ($s->offenses === 0 ? '1st ban' : 'ban #'.($s->offenses + 1).' · ×'.Format::number($multiplier ** $s->offenses)),
                'since' => Format::since($s->at),
                'remaining' => Format::duration($s->remainingSeconds()),
            ], $shown),
            'activeCount' => \count($bans),
            'recidivists' => \count(array_filter($bans, static fn (IpState $s): bool => $s->offenses > 0)),
            'allowlist' => $this->settings->allowlist,
            'blocklist' => $this->settings->blocklist,
            'allows' => array_map(static fn (IpState $s): array => ['ip' => $s->ip, 'remaining' => Format::duration($s->remainingSeconds()), 'reason' => $s->reason], $allows),
            'invalid' => [...(new IpMatcher($this->settings->allowlist))->invalidEntries(), ...(new IpMatcher($this->settings->blocklist))->invalidEntries()],
            'policy' => \sprintf(
                '%d blocked requests in %d min → %s, duration ×%s on each repeat offense, %s maximum%s',
                $this->settings->autoBanThreshold,
                $this->settings->autoBanWindowMinutes,
                Format::duration($this->settings->banMinutes * 60),
                Format::number($this->settings->banMultiplier),
                Format::duration($this->settings->maxBanMinutes * 60),
                $this->settings->autoBan ? '' : ' (automatic banning disabled)',
            ),
            'durations' => ['1h' => '1 hour', '24h' => '24 hours', '7d' => '7 days'],
        ]);
    }

    public function ban(Request $request): JsonResponse|RedirectResponse
    {
        [$ip, $error] = $this->ip($request);
        if ($ip === null) {
            return $this->done($request, 'parry.ip', $error, false);
        }

        $minutes = self::DURATIONS[(string) $request->input('duration', '24h')] ?? 1440;
        $state = $this->bans->ban($ip, $minutes, $this->reason($request), $this->by($request));
        $this->logger->banChange('banned', $state, $state->by);
        $this->statistics->recordBan();

        return $this->done($request, 'parry.ip', $ip.' is banned for '.Format::duration($minutes * 60).'.');
    }

    public function unban(Request $request): JsonResponse|RedirectResponse
    {
        [$ip, $error] = $this->ip($request);
        if ($ip === null) {
            return $this->done($request, 'parry.ip', $error, false);
        }

        $existed = $this->bans->unban($ip);
        if ($existed) {
            $this->logger->banChange('unbanned', $ip, $this->by($request));
        }

        return $this->done($request, 'parry.ip', $existed ? $ip.' unbanned.' : $ip.' was not banned.');
    }

    public function allow(Request $request): JsonResponse|RedirectResponse
    {
        [$ip, $error] = $this->ip($request);
        if ($ip === null) {
            return $this->done($request, 'parry.ip', $error, false);
        }

        $minutes = self::DURATIONS[(string) $request->input('duration', '1h')] ?? 60;
        $this->bans->allow($ip, $minutes, $this->reason($request), $this->by($request));

        return $this->done($request, 'parry.ip', $ip.' is allowed (not inspected) for '.Format::duration($minutes * 60).'.');
    }

    /**
     * @return array{0: string|null, 1: string}
     */
    private function ip(Request $request): array
    {
        $raw = trim((string) $request->input('ip', ''));
        $subject = $this->bans->subjectFor($raw);

        if ($subject !== null) {
            return [$subject, ''];
        }

        return [null, str_contains($raw, '/')
            ? 'Only IPv6 /'.$this->settings->ipv6Prefix.' ranges can be banned dynamically; other ranges belong in the blocklist of config/parry.php.'
            : 'Invalid IP address.'];
    }

    private function reason(Request $request): string
    {
        return mb_substr(trim((string) $request->input('reason', '')), 0, 200);
    }

    private function by(Request $request): string
    {
        $id = $request->user()?->getAuthIdentifier();

        return 'admin'.(\is_scalar($id) ? ':'.$id : '');
    }
}
