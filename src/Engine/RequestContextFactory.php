<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Engine;

use Illuminate\Container\Container;
use Illuminate\Http\Request;
use Loogaroo\Parry\Settings;
use Loogaroo\Parry\Support\Wildcard;
use Symfony\Component\HttpFoundation\File\UploadedFile;

/**
 * Extracts the values to inspect from an HTTP request, within the size
 * limits (per value and in total) and the depth limit.
 *
 * The binary content of files is never read: only the original name (and
 * thus the extension) is inspected.
 */
final class RequestContextFactory
{
    /** Inspection of every header ("*"). */
    private readonly bool $allHeaders;

    /** Headers never inspected (compiled expression). */
    private readonly ?string $headerExclusions;

    /** Livewire update endpoints (compiled expression), null when disabled. */
    private readonly ?string $livewirePaths;

    /** Key Livewire signs its snapshots with (APP_KEY), resolved on first use. */
    private ?string $livewireKey = null;

    /**
     * @param  (\Closure(): string)|null  $livewireKeyResolver  Signing key resolver (defaults to the application encrypter key).
     */
    public function __construct(
        private readonly Settings $settings,
        private readonly ?\Closure $livewireKeyResolver = null,
    ) {
        $this->allHeaders = \in_array('*', $settings->headers, true);
        $this->headerExclusions = Wildcard::compileInsensitive($settings->headerExclusions);
        $this->livewirePaths = $settings->livewire ? Wildcard::compile($settings->livewirePaths) : null;
    }

    /**
     * Builds the inspection context of the request.
     */
    public function make(Request $request, ?string $routeName = null): RequestContext
    {
        $bag = new TargetBag($this->settings->maxTotalLength, $this->settings->maxValueLength);
        $parameterCount = 0;

        $settings = $this->settings;

        if ($settings->inspectPath) {
            $bag->add(TargetSource::Path, '', $request->getPathInfo());
        }

        if ($settings->inspectQuery) {
            $parameterCount += $this->flatten($bag, TargetSource::Query, $request->query->all(), '', 0, $settings->inspectParameterNames);
        }

        if ($settings->inspectBody) {
            $parameterCount += $this->body($bag, $request);
        }

        if ($settings->inspectCookies) {
            $this->flatten($bag, TargetSource::Cookie, $request->cookies->all(), '', 0, false);
        }

        if ($this->allHeaders) {
            foreach ($request->headers->all() as $header => $values) {
                $header = strtolower((string) $header);
                if (Wildcard::matches($this->headerExclusions, $header)) {
                    continue;
                }
                foreach ($values as $value) {
                    if (\is_string($value) && $value !== '') {
                        $bag->add(TargetSource::Header, $header, $value);
                    }
                }
            }
        } else {
            foreach ($settings->headers as $header) {
                $value = $request->headers->get($header);
                if ($value !== null && $value !== '') {
                    $bag->add(TargetSource::Header, $header, $value);
                }
            }
        }

        // Bearer token: only the header of a JWT is inspected, never its content or signature.
        if (preg_match('/^bearer\s+(e[yw][\w-]+\.)/i', (string) $request->headers->get('authorization'), $token) === 1) {
            $bag->add(TargetSource::Header, 'authorization', $token[1]);
        }

        if ($settings->inspectFiles) {
            $this->files($bag, $request->files->all(), '', 0);
        }

        $length = $request->headers->get('content-length');

        try {
            $host = strtolower($request->getHost());
        } catch (\Throwable) {
            // Invalid Host header (SuspiciousOperationException): reported by the rules.
            $host = null;
        }

        $context = new RequestContext(
            ip: (string) $request->ip(),
            method: strtoupper($request->getMethod()),
            path: $request->path(),
            targets: $bag->targets,
            contentType: $request->headers->get('content-type'),
            contentLength: is_numeric($length) ? (int) $length : null,
            parameterCount: $parameterCount,
            truncated: $bag->truncated,
            budgetExceeded: $bag->budgetExceeded,
            host: $host,
            forwardedHost: $request->headers->get('x-forwarded-host'),
            userAgent: (string) $request->userAgent(),
            routeName: $routeName,
        );

        return $context;
    }

    /**
     * Adds the body values: form, JSON or raw content (XML…).
     */
    private function body(TargetBag $bag, Request $request): int
    {
        // Laravel also exposes a decoded JSON body here (Request::createFromBase()).
        $form = $request->request->all();
        if ($form !== []) {
            return $this->flatten($bag, TargetSource::Body, $this->livewire($request, $form), '', 0, $this->settings->inspectParameterNames);
        }

        $contentType = strtolower((string) $request->headers->get('content-type'));
        if (str_starts_with($contentType, 'multipart/form-data')) {
            return 0;
        }

        $content = $request->getContent();
        if ($content === '') {
            return 0;
        }

        if ($request->isJson()) {
            $decoded = json_decode($content, true, max(1, $this->settings->maxDepth + 1));
            if (\is_array($decoded)) {
                return $this->flatten($bag, TargetSource::Body, $this->livewire($request, $decoded), '', 0, $this->settings->inspectParameterNames);
            }
        }

        // Unstructured content or invalid JSON: inspected as is (truncated).
        $bag->add(TargetSource::Body, '', $content);

        return 1;
    }

    /**
     * Livewire update: replaces each component's snapshot (a JSON string)
     * with what remains to inspect. Other requests are returned untouched.
     *
     * A snapshot whose signature is valid was produced by the server: only
     * "memo.children", which Livewire leaves out of the signature, is kept.
     * Otherwise (forged, unknown key) the snapshot is decoded so its values
     * are inspected one by one, without the JSON quotes around them.
     *
     * @param  array<mixed>  $payload
     * @return array<mixed>
     */
    private function livewire(Request $request, array $payload): array
    {
        if ($this->livewirePaths === null
            || ! \is_array($payload['components'] ?? null)
            || ! Wildcard::matches($this->livewirePaths, $request->path())) {
            return $payload;
        }

        foreach ($payload['components'] as $index => $component) {
            if (! \is_array($component) || ! \is_string($component['snapshot'] ?? null)) {
                continue;
            }

            $snapshot = json_decode($component['snapshot'], true);
            if (! \is_array($snapshot)) {
                continue;
            }

            if ($this->signedSnapshot($snapshot)) {
                $memo = \is_array($snapshot['memo'] ?? null) ? $snapshot['memo'] : [];
                $snapshot = \is_array($memo['children'] ?? null) && $memo['children'] !== [] ? ['memo' => ['children' => $memo['children']]] : [];
            }

            $component['snapshot'] = $snapshot;
            $payload['components'][$index] = $component;
        }

        return $payload;
    }

    /**
     * Checks a Livewire snapshot's checksum: HMAC-SHA256 of its JSON without
     * the checksum, keyed with APP_KEY, "memo.children" excluded (Livewire 3
     * and 4) or included (early Livewire 3).
     *
     * @param  array<mixed>  $snapshot
     */
    private function signedSnapshot(array $snapshot): bool
    {
        $checksum = $snapshot['checksum'] ?? null;
        if (! \is_string($checksum) || $checksum === '') {
            return false;
        }

        $key = $this->livewireKey();
        if ($key === '') {
            return false;
        }

        unset($snapshot['checksum']);
        $variants = [$snapshot];
        if (\is_array($snapshot['memo'] ?? null) && \array_key_exists('children', $snapshot['memo'])) {
            unset($snapshot['memo']['children']);
            array_unshift($variants, $snapshot);
        }

        foreach ($variants as $variant) {
            $json = json_encode($variant);
            if (\is_string($json) && hash_equals(hash_hmac('sha256', $json, $key), $checksum)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Livewire signing key; empty when unavailable (no APP_KEY).
     */
    private function livewireKey(): string
    {
        if ($this->livewireKey === null) {
            try {
                $resolver = $this->livewireKeyResolver ?? static fn (): string => (string) Container::getInstance()->make('encrypter')->getKey();
                $this->livewireKey = $resolver();
            } catch (\Throwable) {
                $this->livewireKey = '';
            }
        }

        return $this->livewireKey;
    }

    /**
     * Flattens a nested array into "dotted.key" targets.
     *
     * @param  array<mixed>  $values
     * @return int Number of leaf values encountered.
     */
    private function flatten(TargetBag $bag, TargetSource $source, array $values, string $prefix, int $depth, bool $names): int
    {
        $count = 0;

        foreach ($values as $key => $value) {
            $key = (string) $key;
            $path = $prefix === '' ? $key : $prefix.'.'.$key;

            if ($names && ! ctype_digit($key)) {
                $bag->add(TargetSource::ParameterName, $path, $key);
            }

            if (\is_array($value)) {
                if ($depth + 1 >= $this->settings->maxDepth) {
                    // Too deeply nested: the remaining content is inspected as a block instead of being ignored.
                    $json = json_encode($value, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR, 512);
                    $bag->add($source, $path, \is_string($json) ? $json : '', true);
                    $count++;

                    continue;
                }
                $count += $this->flatten($bag, $source, $value, $path, $depth + 1, $names);

                continue;
            }

            $count++;

            if (\is_string($value)) {
                $bag->add($source, $path, $value);
            } elseif (\is_int($value) || \is_float($value)) {
                // Numbers carry no attack: no need to inspect them.
                continue;
            }
        }

        return $count;
    }

    /**
     * Adds the original names of uploaded files.
     *
     * @param  array<mixed>  $files
     */
    private function files(TargetBag $bag, array $files, string $prefix, int $depth): void
    {
        foreach ($files as $key => $file) {
            $path = $prefix === '' ? (string) $key : $prefix.'.'.$key;

            if ($file instanceof UploadedFile) {
                $bag->add(TargetSource::File, $path, $file->getClientOriginalName());
            } elseif (\is_array($file) && $depth + 1 < $this->settings->maxDepth) {
                $this->files($bag, $file, $path, $depth + 1);
            }
        }
    }
}
