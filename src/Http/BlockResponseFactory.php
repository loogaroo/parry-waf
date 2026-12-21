<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Http;

use Illuminate\Contracts\View\Factory as ViewFactory;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Loogaroo\Parry\Engine\Action;
use Loogaroo\Parry\Engine\Verdict;
use Loogaroo\Parry\Settings;
use Loogaroo\Parry\Support\Ulid;
use Symfony\Component\HttpFoundation\Response as SymfonyResponse;
use Throwable;

/**
 * Builds the block (403) and rate limit (429) responses.
 *
 * The response only contains the incident id: never the rule details, nor
 * the name of the WAF (no fingerprinting).
 */
final class BlockResponseFactory
{
    public function __construct(
        private readonly Settings $settings,
        private readonly ViewFactory $views,
    ) {}

    /**
     * Response matching the verdict.
     */
    public function for(Request $request, Verdict $verdict): SymfonyResponse
    {
        $incidentId = $verdict->incidentId ?? Ulid::generate();

        if ($verdict->action === Action::RateLimit) {
            return $this->build($request, 429, $incidentId, 'Too Many Requests.', [
                'Retry-After' => (string) max(1, $verdict->retryAfter ?? 60),
            ]);
        }

        return $this->build($request, $this->settings->responseStatus, $incidentId, 'Forbidden.');
    }

    /**
     * Generic block response (internal error in fail closed mode).
     */
    public function forbidden(Request $request, ?string $incidentId = null): SymfonyResponse
    {
        return $this->build($request, $this->settings->responseStatus, $incidentId ?? Ulid::generate(), 'Forbidden.');
    }

    /**
     * @param  array<string, string>  $headers
     */
    private function build(Request $request, int $status, string $incidentId, string $message, array $headers = []): SymfonyResponse
    {
        $headers += ['Cache-Control' => 'no-store, private'];

        if ($request->expectsJson()) {
            return new JsonResponse(['message' => $message, 'incident_id' => $incidentId], $status, $headers);
        }

        try {
            /** @var view-string $view */
            $view = $this->settings->responseView;
            $html = $this->views->make($view, [
                'incidentId' => $incidentId,
                'status' => $status,
            ])->render();
        } catch (Throwable) {
            $html = 'Request refused. Reference: '.htmlspecialchars($incidentId, ENT_QUOTES);
        }

        return new Response($html, $status, $headers + ['Content-Type' => 'text/html; charset=UTF-8']);
    }
}
