<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Admin\Http\Controllers;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Loogaroo\Parry\Admin\Support\IpOrigin;

/**
 * Origin of an IP address (incident details).
 */
final class IpOriginController
{
    public function __invoke(Request $request, IpOrigin $origin): JsonResponse
    {
        $ip = $request->query('ip');
        $result = \is_string($ip) ? $origin->lookup($ip) : null;

        return $result === null
            ? new JsonResponse(['message' => 'Invalid IP address.'], 422)
            : new JsonResponse($result);
    }
}
