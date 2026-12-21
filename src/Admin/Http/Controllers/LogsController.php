<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Admin\Http\Controllers;

use Illuminate\Contracts\View\Factory as ViewFactory;
use Illuminate\Contracts\View\View;
use Illuminate\Http\Request;
use Loogaroo\Parry\Admin\Support\Format;
use Loogaroo\Parry\Admin\Support\IncidentPresenter;
use Loogaroo\Parry\Admin\Support\LogLine;
use Loogaroo\Parry\Admin\Support\LogReader;
use Loogaroo\Parry\Settings;
use Loogaroo\Parry\Support\ParryCache;
use Symfony\Component\HttpFoundation\BinaryFileResponse;
use Symfony\Component\HttpFoundation\ResponseHeaderBag;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;

/**
 * Reads parry.log from the end, with pagination, search, daily file
 * selection and download.
 */
final class LogsController extends AdminController
{
    private const PER_PAGE = 50;

    private const LEVELS = ['debug', 'info', 'notice', 'warning', 'error', 'critical', 'alert', 'emergency'];

    public function __construct(
        Settings $settings,
        ViewFactory $views,
        ParryCache $cache,
        private readonly IncidentPresenter $presenter,
    ) {
        parent::__construct($settings, $views, $cache);
    }

    public function index(Request $request): View
    {
        $reader = $this->reader();
        $files = $reader?->files() ?? [];
        $name = $request->query('file');
        $file = $reader?->resolve(\is_string($name) && $name !== '' ? $name : null);
        $current = $file === null ? null : basename($file);

        $level = $request->query('level');
        $level = \is_string($level) && \in_array($level, self::LEVELS, true) ? $level : '';
        $q = $request->query('q');
        $q = \is_string($q) ? mb_substr(trim($q), 0, 200) : '';
        $before = $request->query('before');
        $before = \is_string($before) && ctype_digit($before) ? (int) $before : null;

        $filter = null;
        if ($level !== '' || $q !== '') {
            // A complete IP is matched whole: "203.0.113.1" must not match "203.0.113.10".
            $ip = filter_var($q, FILTER_VALIDATE_IP) !== false ? '/(?<![\da-f.:])'.preg_quote($q, '/').'(?![\da-f.:])/i' : null;
            $filter = static fn (string $line): bool => ($level === '' || str_contains($line, '"level":"'.$level.'"'))
                && ($q === '' || ($ip === null ? stripos($line, $q) !== false : preg_match($ip, $line) === 1));
        }

        $result = $file === null ? ['lines' => [], 'next' => null, 'scanned' => 0] : (new LogReader((string) $this->path()))->tail($file, self::PER_PAGE, $before, $filter);

        $wanted = $request->query('id');
        $selected = null;
        $incidents = [];
        $lines = [];
        foreach ($result['lines'] as $line) {
            $event = json_decode($line, true);
            $event = \is_array($event) ? $event : null;
            $lineLevel = \is_string($event['level'] ?? null) ? $event['level'] : '';

            // Shown from the log line itself: the incident may have left the cache.
            $incident = null;
            if ($event !== null && \is_string($event['incident_id'] ?? null) && ($event['action'] ?? null) !== 'unbanned') {
                $incident = \count($incidents);
                $incidents[] = $this->presenter->present($event);
                if ($event['incident_id'] === $wanted) {
                    $selected ??= $incident;
                }
            }

            $lines[] = [
                'incident' => $incident,
                'time' => Format::time($event['timestamp'] ?? null),
                'level' => $lineLevel !== '' ? $lineLevel : '—',
                'badge' => match ($lineLevel) {
                    'error', 'critical', 'alert', 'emergency' => 'badge--error',
                    'warning', 'notice' => 'badge--rate',
                    default => 'badge--logged',
                },
                'action' => \is_string($event['action'] ?? null) ? $event['action'] : '',
                'raw' => $line,
                'segments' => $event === null ? [['text' => $line, 'type' => 'text']] : LogLine::segments($event),
            ];
        }

        return $this->page('parry::admin.logs', 'logs', 'Logs', [
            'files' => array_map(static fn (array $f): array => $f + ['label' => $f['name'].' · '.Format::bytes($f['size'])], $files),
            'current' => $current,
            'level' => $level,
            'levels' => self::LEVELS,
            'q' => $q,
            'lines' => $lines,
            'incidents' => $incidents,
            'selected' => $selected,
            'next' => $result['next'],
            'before' => $before,
            'path' => $this->path(),
        ]);
    }

    public function download(Request $request): BinaryFileResponse
    {
        $name = $request->query('file');
        $file = $this->reader()?->resolve(\is_string($name) && $name !== '' ? $name : null);

        if ($file === null) {
            throw new NotFoundHttpException;
        }

        return (new BinaryFileResponse($file, 200, ['Content-Type' => 'text/plain; charset=UTF-8']))
            ->setContentDisposition(ResponseHeaderBag::DISPOSITION_ATTACHMENT, basename($file));
    }

    private function reader(): ?LogReader
    {
        $path = $this->path();

        return $path === null ? null : new LogReader($path);
    }

    /**
     * Path of the log channel file (null when the channel does not write to a file).
     */
    private function path(): ?string
    {
        $path = config('logging.channels.'.$this->settings->logChannel.'.path');

        return \is_string($path) && $path !== '' ? $path : null;
    }
}
