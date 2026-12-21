<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Engine;

use Loogaroo\Parry\Settings;
use Loogaroo\Parry\Support\Wildcard;

/**
 * Exclusions compiled once: paths, routes, static extensions and
 * fine-grained per-parameter exclusions.
 */
final class Exclusions
{
    private readonly ?string $paths;

    /** @var array<string, true> */
    private readonly array $routes;

    /** @var array<string, true> */
    private readonly array $staticExtensions;

    /**
     * @var list<array{paths: ?string, routes: array<string, true>, parameters: ?string, all: bool, categories: array<string, true>, rules: array<string, true>}>
     */
    private readonly array $parameters;

    public function __construct(Settings $settings)
    {
        $paths = $settings->excludedPaths;

        // The Parry admin is never inspected (it stays authenticated).
        if ($settings->adminEnabled && $settings->adminDomain === null && $settings->adminPath !== '') {
            $paths[] = $settings->adminPath;
            $paths[] = $settings->adminPath.'/*';
        }

        $this->paths = Wildcard::compile($paths);
        $this->routes = array_fill_keys($settings->excludedRoutes, true);
        $this->staticExtensions = array_fill_keys($settings->staticExtensions, true);

        $parameters = [];
        foreach ($settings->parameterExclusions as $entry) {
            $names = self::strings($entry['parameters'] ?? []);
            if ($names === []) {
                continue;
            }

            $categories = self::strings($entry['categories'] ?? []);
            $rules = array_map(strtoupper(...), self::strings($entry['rules'] ?? []));

            $parameters[] = [
                'paths' => Wildcard::compile(self::strings($entry['paths'] ?? [])),
                'routes' => array_fill_keys(self::strings($entry['routes'] ?? []), true),
                'parameters' => self::parameterPattern($names),
                'all' => $categories === [] && $rules === [],
                'categories' => array_fill_keys($categories, true),
                'rules' => array_fill_keys($rules, true),
            ];
        }
        $this->parameters = $parameters;
    }

    /**
     * Whether the path (Request::path() format) is excluded from inspection.
     */
    public function excludesPath(string $path): bool
    {
        return Wildcard::matches($this->paths, $path);
    }

    /**
     * Whether route name exclusions are configured (which requires
     * resolving the route, since the global middleware runs before
     * routing).
     */
    public function needsRouteName(): bool
    {
        if ($this->routes !== []) {
            return true;
        }

        foreach ($this->parameters as $entry) {
            if ($entry['routes'] !== []) {
                return true;
            }
        }

        return false;
    }

    /**
     * Whether the named route is excluded from inspection.
     */
    public function excludesRoute(?string $routeName): bool
    {
        return $routeName !== null && isset($this->routes[$routeName]);
    }

    /**
     * Whether the path points to a static file (ignored extension).
     */
    public function isStaticAsset(string $path): bool
    {
        if ($this->staticExtensions === []) {
            return false;
        }

        $dot = strrpos($path, '.');
        if ($dot === false || strrpos($path, '/') > $dot) {
            return false;
        }

        return isset($this->staticExtensions[strtolower(substr($path, $dot + 1))]);
    }

    /**
     * Selects the parameter exclusions that apply to a request.
     */
    public function forRequest(string $path, ?string $routeName): ParameterExclusions
    {
        $applicable = [];

        foreach ($this->parameters as $entry) {
            $scoped = $entry['paths'] !== null || $entry['routes'] !== [];

            if ($scoped
                && ! Wildcard::matches($entry['paths'], $path)
                && ! ($routeName !== null && isset($entry['routes'][$routeName]))) {
                continue;
            }

            $applicable[] = [
                'parameters' => (string) $entry['parameters'],
                'all' => $entry['all'],
                'categories' => $entry['categories'],
                'rules' => $entry['rules'],
            ];
        }

        return new ParameterExclusions($applicable);
    }

    /**
     * Compiles parameter names (wildcards allowed) into an expression
     * tested against the key ("content", "items.*.body") or the full target
     * name ("body.content", "header.user-agent").
     *
     * @param  list<string>  $names
     */
    private static function parameterPattern(array $names): string
    {
        $parts = array_map(static fn (string $n): string => str_replace('\*', '.*', preg_quote($n, '#')), $names);

        return '#^(?:'.implode('|', $parts).')$#s';
    }

    /**
     * @return list<string>
     */
    private static function strings(mixed $value): array
    {
        $value = \is_string($value) ? [$value] : (\is_array($value) ? $value : []);

        return array_values(array_filter($value, static fn (mixed $v): bool => \is_string($v) && $v !== ''));
    }
}
