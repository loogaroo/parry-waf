<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Admin\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;

/**
 * Serves the admin assets (CSS, JS, favicon) from the package: no
 * publishing and no front-end dependency. Cached long-term when the URL
 * carries the right fingerprint ("?v=").
 */
final class AssetController
{
    private const FILES = [
        'parry.css' => 'text/css; charset=UTF-8',
        'parry.js' => 'text/javascript; charset=UTF-8',
        'favicon.svg' => 'image/svg+xml',
    ];

    public function __invoke(Request $request, string $file): Response
    {
        if (! isset(self::FILES[$file])) {
            throw new NotFoundHttpException;
        }

        $path = self::path($file);
        $hash = self::hash($file);

        if ($request->headers->get('If-None-Match') === '"'.$hash.'"') {
            return new Response('', 304, ['ETag' => '"'.$hash.'"']);
        }

        return new Response((string) file_get_contents($path), 200, [
            'Content-Type' => self::FILES[$file],
            'ETag' => '"'.$hash.'"',
            'Cache-Control' => $request->query('v') === $hash ? 'public, max-age=31536000, immutable' : 'no-cache',
        ]);
    }

    /**
     * Short fingerprint of the file (for URL versioning).
     */
    public static function hash(string $file): string
    {
        static $hashes = [];

        return $hashes[$file] ??= substr((string) md5_file(self::path($file)), 0, 12);
    }

    private static function path(string $file): string
    {
        return __DIR__.'/../../../../resources/admin/'.$file;
    }
}
