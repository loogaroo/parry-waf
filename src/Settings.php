<?php

declare(strict_types=1);

namespace Loogaroo\Parry;

use Loogaroo\Parry\Engine\Mode;

/**
 * Effective Parry configuration, read once from config('parry') and then
 * typed: the critical path no longer touches the configuration repository.
 */
final readonly class Settings
{
    /** Default Livewire update endpoints (v3: "livewire/update", v4: "livewire-{hash}/update"). */
    public const LIVEWIRE_PATHS = ['livewire/update', 'livewire-*/update', '*/livewire/update', '*/livewire-*/update'];

    /**
     * @param  list<string>  $headers  Inspected headers (lowercase); "*" = all.
     * @param  list<string>  $headerExclusions  Headers never inspected (lowercase, wildcards allowed).
     * @param  list<string>  $disabledRules
     * @param  list<string>  $customRules  Additional rule classes provided by the application.
     * @param  list<string>  $excludedPaths
     * @param  list<string>  $excludedRoutes
     * @param  list<array<string, mixed>>  $parameterExclusions
     * @param  list<string>  $staticExtensions  Lowercase extensions, without the dot.
     * @param  list<string>  $allowedMethods  Uppercase HTTP methods.
     * @param  list<string>  $allowlist  IPs or CIDR ranges always allowed.
     * @param  list<string>  $blocklist  IPs or CIDR ranges always blocked.
     * @param  array<string, array{paths: list<string>, methods: list<string>, max: int, decay: int}>  $floodGroups
     * @param  array<string, string>  $logLevels  PSR-3 level per logged action.
     * @param  list<string>  $redact  Key fragments whose value is redacted.
     * @param  array{minute: int, hour: int, day: int}  $statsRetention  Bucket retention (minutes, hours, days).
     * @param  list<string>  $strictPaths  Paths where an incomplete inspection blocks immediately.
     * @param  list<string>  $allowedHosts  Allowed hosts (wildcards allowed); empty = check disabled.
     * @param  list<string>  $livewirePaths  Livewire update endpoints (wildcards allowed).
     */
    public function __construct(
        public Mode $mode = Mode::Detect,
        public int $blockThreshold = 5,
        public int $paranoiaLevel = 1,
        public bool $failOpen = true,
        public bool $pcreFailOpen = true,
        public bool $autoRegister = false,
        public bool $inspectPath = true,
        public bool $inspectQuery = true,
        public bool $inspectBody = true,
        public bool $inspectParameterNames = true,
        public bool $inspectCookies = true,
        public bool $inspectFiles = true,
        public array $headers = [],
        public int $maxValueLength = 8192,
        public int $maxTotalLength = 65536,
        public int $maxDepth = 8,
        public array $disabledRules = [],
        public array $customRules = [],
        public array $excludedPaths = [],
        public array $excludedRoutes = [],
        public array $parameterExclusions = [],
        public array $staticExtensions = [],
        public array $allowedMethods = [],
        public int $maxBodySize = 10485760,
        public int $maxParameters = 500,
        public int $responseStatus = 403,
        public string $responseView = 'parry::block',
        public bool $adminEnabled = true,
        public string $adminPath = 'parry',
        public ?string $adminDomain = null,
        public ?string $cacheStore = null,
        public string $cachePrefix = 'parry:',
        public array $allowlist = [],
        public array $blocklist = [],
        public bool $autoBan = true,
        public int $autoBanThreshold = 5,
        public int $autoBanWindowMinutes = 10,
        public int $banMinutes = 60,
        public float $banMultiplier = 2.0,
        public int $maxBanMinutes = 10080,
        public int $offenseMemoryDays = 30,
        public bool $flood = true,
        public ?int $floodPerIpMax = null,
        public int $floodPerIpDecay = 60,
        public ?int $floodGlobalMax = null,
        public int $floodGlobalDecay = 60,
        public array $floodGroups = [],
        public string $logChannel = 'parry',
        public array $logLevels = [],
        public array $redact = [],
        public int $maxExcerptLength = 200,
        public bool $logBannedRequests = false,
        public bool $statsEnabled = true,
        public string $statsDriver = 'auto',
        public float $sampleRate = 0.01,
        public int $topSize = 100,
        public int $recentSize = 500,
        public array $statsRetention = ['minute' => 120, 'hour' => 168, 'day' => 90],
        public array $strictPaths = [],
        public int $ipv6Prefix = 64,
        public bool $bruteForce = true,
        public int $bruteForceIpAttempts = 10,
        public int $bruteForceAccountAttempts = 20,
        public int $bruteForceDecayMinutes = 10,
        public bool $notFoundScan = true,
        public int $notFoundMax = 30,
        public int $notFoundDecaySeconds = 60,
        public array $allowedHosts = [],
        public array $headerExclusions = [],
        public bool $livewire = true,
        public array $livewirePaths = self::LIVEWIRE_PATHS,
    ) {}

    /**
     * Builds the settings from the "parry" configuration array.
     *
     * @param  array<mixed>  $config
     */
    public static function fromArray(array $config): self
    {
        $inspection = self::array($config, 'inspection');
        $exclusions = self::array($config, 'exclusions');
        $protocol = self::array($config, 'protocol');
        $response = self::array($config, 'response');
        $admin = self::array($config, 'admin');
        $rules = self::array($config, 'rules');

        $parameterExclusions = [];
        foreach (self::array($exclusions, 'parameters') as $entry) {
            if (\is_array($entry)) {
                /** @var array<string, mixed> $entry */
                $parameterExclusions[] = $entry;
            }
        }

        $adminDomain = $admin['domain'] ?? null;
        $cache = self::array($config, 'cache');
        $ip = self::array($config, 'ip');
        $autoBan = self::array($ip, 'auto_ban');
        $flood = self::array($config, 'flood');
        $perIp = self::array($flood, 'per_ip');
        $global = self::array($flood, 'global');
        $cacheStore = $cache['store'] ?? null;
        $logging = self::array($config, 'logging');
        $stats = self::array($config, 'stats');
        $retention = self::array($stats, 'retention');
        $sampleRate = $stats['sample_rate'] ?? 0.01;
        $abuse = self::array($config, 'abuse');
        $bruteForce = self::array($abuse, 'brute_force');
        $notFound = self::array($abuse, 'not_found');
        $hosts = self::array($config, 'hosts');
        // A configuration published before this option has no "livewire" key: defaults apply.
        $livewire = self::array($inspection, 'livewire');
        $logLevels = [];
        foreach (self::array($logging, 'levels') as $action => $level) {
            if (\is_string($level) && \in_array(strtolower($level), ['debug', 'info', 'notice', 'warning', 'error', 'critical', 'alert', 'emergency'], true)) {
                $logLevels[(string) $action] = strtolower($level);
            }
        }

        $floodGroups = [];
        foreach (self::array($flood, 'groups') as $name => $group) {
            if (! \is_array($group) || self::strings($group, 'paths') === []) {
                continue;
            }
            $floodGroups[(string) $name] = [
                'paths' => self::strings($group, 'paths'),
                'methods' => array_map(strtoupper(...), self::strings($group, 'methods')),
                'max' => max(1, self::int($group, 'max', 10)),
                'decay' => max(1, self::int($group, 'decay', 60)),
            ];
        }

        return new self(
            mode: Mode::fromConfig($config['mode'] ?? 'detect'),
            blockThreshold: max(1, self::int($config, 'block_threshold', 5)),
            paranoiaLevel: min(4, max(1, self::int($config, 'paranoia_level', 1))),
            failOpen: self::bool($config, 'fail_open', true),
            pcreFailOpen: self::bool($config, 'pcre_fail_open', true),
            autoRegister: self::bool($config, 'auto_register', false),
            inspectPath: self::bool($inspection, 'path', true),
            inspectQuery: self::bool($inspection, 'query', true),
            inspectBody: self::bool($inspection, 'body', true),
            inspectParameterNames: self::bool($inspection, 'parameter_names', true),
            inspectCookies: self::bool($inspection, 'cookies', true),
            inspectFiles: self::bool($inspection, 'files', true),
            headers: array_map(strtolower(...), self::strings($inspection, 'headers')),
            maxValueLength: max(64, self::int($inspection, 'max_value_length', 8192)),
            maxTotalLength: max(256, self::int($inspection, 'max_total_length', 65536)),
            maxDepth: max(1, self::int($inspection, 'max_depth', 8)),
            disabledRules: array_map(strtoupper(...), self::strings($rules, 'disabled')),
            customRules: self::strings($rules, 'custom'),
            excludedPaths: self::strings($exclusions, 'paths'),
            excludedRoutes: self::strings($exclusions, 'routes'),
            parameterExclusions: $parameterExclusions,
            staticExtensions: array_map(static fn (string $e): string => strtolower(ltrim($e, '.')), self::strings($exclusions, 'static_extensions')),
            allowedMethods: array_map(strtoupper(...), self::strings($protocol, 'allowed_methods')),
            maxBodySize: self::int($protocol, 'max_body_size', 10485760),
            maxParameters: self::int($protocol, 'max_parameters', 500),
            responseStatus: self::int($response, 'status', 403),
            responseView: \is_string($response['view'] ?? null) ? $response['view'] : 'parry::block',
            adminEnabled: self::bool($admin, 'enabled', true),
            adminPath: trim(\is_string($admin['path'] ?? null) ? $admin['path'] : 'parry', '/'),
            adminDomain: \is_string($adminDomain) && $adminDomain !== '' ? $adminDomain : null,
            cacheStore: \is_string($cacheStore) && $cacheStore !== '' ? $cacheStore : null,
            cachePrefix: \is_string($cache['prefix'] ?? null) ? $cache['prefix'] : 'parry:',
            allowlist: self::strings($ip, 'allowlist'),
            blocklist: self::strings($ip, 'blocklist'),
            autoBan: self::bool($autoBan, 'enabled', true),
            autoBanThreshold: max(1, self::int($autoBan, 'threshold', 5)),
            autoBanWindowMinutes: max(1, self::int($autoBan, 'window_minutes', 10)),
            banMinutes: max(1, self::int($autoBan, 'ban_minutes', 60)),
            banMultiplier: max(1.0, is_numeric($autoBan['multiplier'] ?? null) ? (float) $autoBan['multiplier'] : 2.0),
            maxBanMinutes: max(1, self::int($autoBan, 'max_ban_minutes', 10080)),
            offenseMemoryDays: max(1, self::int($autoBan, 'offense_memory_days', 30)),
            flood: self::bool($flood, 'enabled', true),
            floodPerIpMax: $perIp === [] ? null : max(1, self::int($perIp, 'max', 300)),
            floodPerIpDecay: max(1, self::int($perIp, 'decay', 60)),
            floodGlobalMax: $global === [] ? null : max(1, self::int($global, 'max', 5000)),
            floodGlobalDecay: max(1, self::int($global, 'decay', 60)),
            floodGroups: $floodGroups,
            logChannel: \is_string($logging['channel'] ?? null) && $logging['channel'] !== '' ? $logging['channel'] : 'parry',
            logLevels: $logLevels,
            redact: self::strings($logging, 'redact'),
            maxExcerptLength: min(1000, max(20, self::int($logging, 'max_excerpt_length', 200))),
            logBannedRequests: self::bool($logging, 'banned_requests', false),
            statsEnabled: self::bool($stats, 'enabled', true),
            statsDriver: \in_array($stats['driver'] ?? 'auto', ['auto', 'cache', 'redis'], true) ? (string) ($stats['driver'] ?? 'auto') : 'auto',
            sampleRate: min(1.0, max(0.0, is_numeric($sampleRate) ? (float) $sampleRate : 0.01)),
            topSize: max(10, self::int($stats, 'top_size', 100)),
            recentSize: max(10, self::int($stats, 'recent_size', 500)),
            statsRetention: [
                'minute' => max(60, self::int($retention, 'minute', 120)),
                'hour' => max(24, self::int($retention, 'hour', 168)),
                'day' => max(30, self::int($retention, 'day', 90)),
            ],
            strictPaths: self::strings($inspection, 'strict_paths'),
            ipv6Prefix: min(128, max(32, self::int($ip, 'ipv6_prefix', 64))),
            bruteForce: self::bool($bruteForce, 'enabled', true),
            bruteForceIpAttempts: max(1, self::int($bruteForce, 'ip_attempts', 10)),
            bruteForceAccountAttempts: max(1, self::int($bruteForce, 'account_attempts', 20)),
            bruteForceDecayMinutes: max(1, self::int($bruteForce, 'decay_minutes', 10)),
            notFoundScan: self::bool($notFound, 'enabled', true),
            notFoundMax: max(1, self::int($notFound, 'max', 30)),
            notFoundDecaySeconds: max(1, self::int($notFound, 'decay_seconds', 60)),
            allowedHosts: array_map(strtolower(...), self::strings($hosts, 'allowed')),
            headerExclusions: array_map(strtolower(...), self::strings($inspection, 'header_exclusions')),
            livewire: self::bool($livewire, 'enabled', true),
            livewirePaths: \array_key_exists('paths', $livewire) ? self::strings($livewire, 'paths') : self::LIVEWIRE_PATHS,
        );
    }

    /**
     * @param  array<mixed>  $config
     * @return array<mixed>
     */
    private static function array(array $config, string $key): array
    {
        $value = $config[$key] ?? [];

        return \is_array($value) ? $value : [];
    }

    /**
     * @param  array<mixed>  $config
     * @return list<string>
     */
    private static function strings(array $config, string $key): array
    {
        $out = [];
        foreach (self::array($config, $key) as $value) {
            if (\is_string($value) && trim($value) !== '') {
                $out[] = trim($value);
            }
        }

        return $out;
    }

    /**
     * @param  array<mixed>  $config
     */
    private static function int(array $config, string $key, int $default): int
    {
        $value = $config[$key] ?? $default;

        return is_numeric($value) ? (int) $value : $default;
    }

    /**
     * @param  array<mixed>  $config
     */
    private static function bool(array $config, string $key, bool $default): bool
    {
        $value = $config[$key] ?? $default;

        if (\is_bool($value)) {
            return $value;
        }

        return filter_var($value, FILTER_VALIDATE_BOOL, FILTER_NULL_ON_FAILURE) ?? $default;
    }
}
