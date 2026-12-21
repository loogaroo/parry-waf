<?php

declare(strict_types=1);

/*
|--------------------------------------------------------------------------
| Parry — WAF for Laravel
|--------------------------------------------------------------------------
|
| Web application firewall configuration. Every important option can be
| overridden with a "PARRY_*" environment variable.
|
| Reminder: Parry is a defense-in-depth layer. It does not replace input
| validation, prepared statements or Blade escaping.
|
*/

return [

    /*
    |--------------------------------------------------------------------------
    | Operating mode
    |--------------------------------------------------------------------------
    |
    | - "off"    : the WAF is fully disabled;
    | - "detect" : attacks are logged but never blocked (recommended for a
    |              progressive rollout);
    | - "block"  : requests exceeding the threshold are blocked.
    |
    */

    'mode' => env('PARRY_MODE', 'detect'),

    /*
    |--------------------------------------------------------------------------
    | Scoring
    |--------------------------------------------------------------------------
    |
    | Every triggered rule adds its score to the total score of the request.
    | The request is blocked (in "block" mode) as soon as the score reaches
    | "block_threshold", or immediately when a "critical" rule matches.
    |
    | "paranoia_level" (1 to 4, like OWASP CRS): the higher it is, the more
    | numerous and strict the rules, and the higher the risk of false
    | positives. Level 1 is designed never to get in the way of normal use,
    | including French text.
    |
    */

    'block_threshold' => (int) env('PARRY_BLOCK_THRESHOLD', 5),

    'paranoia_level' => (int) env('PARRY_PARANOIA_LEVEL', 1),

    /*
    |--------------------------------------------------------------------------
    | Fault tolerance
    |--------------------------------------------------------------------------
    |
    | "fail_open": if an internal error happens in the WAF, the request is
    | let through (the error is logged). Set it to "false" to block on error
    | (fail closed): only when security matters more than availability.
    |
    | "pcre_fail_open": same principle when a regular expression fails
    | (backtracking limit reached, invalid UTF-8…).
    |
    */

    'fail_open' => (bool) env('PARRY_FAIL_OPEN', true),

    'pcre_fail_open' => (bool) env('PARRY_PCRE_FAIL_OPEN', true),

    /*
    |--------------------------------------------------------------------------
    | Automatic middleware registration
    |--------------------------------------------------------------------------
    |
    | When "true", the service provider adds the middleware at the top of the
    | global stack. Otherwise, add it yourself in "bootstrap/app.php":
    |
    |     $middleware->prepend(\Loogaroo\Parry\Http\Middleware\ParryMiddleware::class);
    |
    */

    'auto_register' => (bool) env('PARRY_AUTO_REGISTER', false),

    /*
    |--------------------------------------------------------------------------
    | Inspected targets
    |--------------------------------------------------------------------------
    |
    | The binary content of uploaded files is never inspected: only their
    | name and extension are.
    |
    | The size limits bound the cost of inspection: beyond them, the value
    | is truncated before analysis.
    |
    */

    'inspection' => [
        'path' => true,
        'query' => true,
        'body' => true,
        'parameter_names' => true,
        'cookies' => true,
        'files' => true,

        // Inspected headers: "*" = all of them, except the "header_exclusions"
        // (wildcards allowed). An explicit list (['user-agent', 'referer'])
        // restricts inspection to those headers.
        'headers' => ['*'],

        // Headers never inspected: high-entropy tokens and ids, technical
        // browser headers, cookies (inspected separately).
        'header_exclusions' => [
            'cookie', 'authorization', 'proxy-authorization', 'x-csrf-token', 'x-xsrf-token',
            'accept', 'accept-*', 'sec-*', 'if-*', 'connection', 'keep-alive', 'content-length',
            'cache-control', 'pragma', 'upgrade-insecure-requests', 'dnt', 'te', 'priority',
        ],

        // Maximum inspected size per value, in bytes.
        'max_value_length' => (int) env('PARRY_MAX_VALUE_LENGTH', 8192),

        // Maximum total inspected size per request, in bytes.
        'max_total_length' => (int) env('PARRY_MAX_TOTAL_LENGTH', 65536),

        // Maximum depth explored in arrays and JSON. Beyond it, the
        // remaining content is inspected as a block (serialized as JSON).
        'max_depth' => 8,

        // A value longer than "max_value_length" is inspected at the start
        // AND at the end. Any incomplete inspection (truncated value, too
        // deeply nested, total budget exceeded) adds the PROTO-009 signature
        // (score 2): an attacker cannot hide a payload behind padding without
        // being reported.
        //
        // On the paths below, an incomplete inspection blocks immediately
        // (e.g. "login", "api/*").
        'strict_paths' => [],

        // Livewire: each component sends back its "snapshot", a JSON document
        // produced and signed by the server (HMAC with APP_KEY). Inspected as
        // raw text it causes false positives (JSON quotes before every value,
        // long values). When its signature is valid, Parry skips it and only
        // inspects what the browser really controls: "updates", "calls" and
        // the unsigned "memo.children". A snapshot with an invalid signature
        // is inspected value by value.
        'livewire' => [
            'enabled' => (bool) env('PARRY_LIVEWIRE', true),
            'paths' => ['livewire/update', 'livewire-*/update', '*/livewire/update', '*/livewire-*/update'],
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Rules
    |--------------------------------------------------------------------------
    |
    | "disabled": ids of rules disabled globally (e.g. "SQLI-004").
    |
    | "custom": application-specific rule classes, implementing
    | Loogaroo\Parry\Rules\Contracts\Rule (values) or RequestRule (whole
    | request). Their ids must be unique.
    |
    */

    'rules' => [
        'disabled' => [],
        'custom' => [],
    ],

    /*
    |--------------------------------------------------------------------------
    | Exclusions
    |--------------------------------------------------------------------------
    |
    | - "paths"      : path patterns not inspected (Str::is syntax, e.g.
    |                  "stripe/webhook", "api/internal/*");
    | - "routes"     : Laravel route names not inspected;
    | - "parameters" : fine-grained exclusions, per path, parameter and
    |                  category or rule. Example: allow HTML in the
    |                  "content" field of posts:
    |
    |     ['paths' => ['posts/*'], 'parameters' => ['content'], 'categories' => ['xss']],
    |
    | - "static_extensions": static file extensions ignored when the request
    |                  reaches PHP.
    |
    | The Parry administration interface is always excluded from inspection
    | (but never from authentication).
    |
    */

    'exclusions' => [
        'paths' => [],
        'routes' => [],
        'parameters' => [],
        'static_extensions' => [
            'css', 'js', 'map', 'png', 'jpg', 'jpeg', 'gif', 'webp', 'avif', 'svg', 'ico',
            'woff', 'woff2', 'ttf', 'eot',
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Protocol anomalies
    |--------------------------------------------------------------------------
    */

    'protocol' => [
        'allowed_methods' => ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],

        // Maximum request body size (Content-Length), in bytes. Large
        // legitimate uploads must go through an exclusion.
        'max_body_size' => (int) env('PARRY_MAX_BODY_SIZE', 10 * 1024 * 1024),

        // Maximum number of parameters (after flattening arrays).
        'max_parameters' => (int) env('PARRY_MAX_PARAMETERS', 500),
    ],

    /*
    |--------------------------------------------------------------------------
    | IP addresses
    |--------------------------------------------------------------------------
    |
    | The IP comes from $request->ip(): configure the application's trusted
    | proxies (TrustProxies) correctly, especially behind Cloudflare or a
    | load balancer.
    |
    | Accepted formats: IPv4, IPv6 and CIDR notation ("10.0.0.0/8",
    | "2001:db8::/32").
    |
    | The blocklist and bans (manual or automatic) apply in both "detect"
    | and "block" modes. Automatic banning itself is only triggered in
    | "block" mode.
    |
    | Cost: one cache read per request (IP state: ban or temporary
    | allowance). The lists below are checked in memory, without any cache
    | access.
    |
    */

    'ip' => [
        // IPv6 addresses are banned and counted per prefix: an attacker
        // usually controls a whole /64. 128 = exact address.
        'ipv6_prefix' => (int) env('PARRY_IPV6_PREFIX', 64),

        'allowlist' => array_filter(explode(',', (string) env('PARRY_IP_ALLOWLIST', ''))),

        'blocklist' => array_filter(explode(',', (string) env('PARRY_IP_BLOCKLIST', ''))),

        // Automatic banning: "threshold" requests blocked by the rules within
        // "window_minutes" minutes (detections below "block_threshold" are
        // logged but never count) trigger a ban of "ban_minutes" minutes, multiplied by
        // "multiplier" on each repeat offense (capped at "max_ban_minutes").
        // Repeat offenses are remembered for "offense_memory_days" days.
        'auto_ban' => [
            'enabled' => (bool) env('PARRY_AUTO_BAN', true),
            'threshold' => (int) env('PARRY_AUTO_BAN_THRESHOLD', 5),
            'window_minutes' => 10,
            'ban_minutes' => (int) env('PARRY_BAN_MINUTES', 60),
            'multiplier' => 2,
            'max_ban_minutes' => 7 * 24 * 60,
            'offense_memory_days' => 30,
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Flood protection / rate limiting
    |--------------------------------------------------------------------------
    |
    | Based on Laravel's RateLimiter (Parry's cache store). Each limit costs
    | one cache write per matching request: by default, only sensitive path
    | groups are limited.
    |
    | "max" requests per "decay" seconds. 429 response with Retry-After in
    | "block" mode; in "detect" mode, exceeding the limit is only logged.
    |
    | Groups: "paths" (Str::is patterns, without the leading "/") and
    | "methods" (empty = every method).
    |
    */

    'flood' => [
        'enabled' => (bool) env('PARRY_FLOOD', true),

        // Per-IP limit on every request (null = disabled).
        'per_ip' => null, // e.g. ['max' => 300, 'decay' => 60]

        // Global limit, all IPs combined (null = disabled).
        'global' => null, // e.g. ['max' => 5000, 'decay' => 60]

        // Per path group limits, per IP.
        'groups' => [
            'auth' => [
                'paths' => ['login', 'register', 'password/*', 'forgot-password', 'reset-password*'],
                'methods' => ['POST'],
                'max' => 10,
                'decay' => 60,
            ],
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Behavioral abuse
    |--------------------------------------------------------------------------
    |
    | Detections that signatures cannot see, counted in the cache only when
    | they happen (never on a clean request):
    |
    | - "brute_force": failed logins (Laravel Auth\Events\Failed event).
    |   Beyond "ip_attempts" failures per IP within "decay_minutes", the IP
    |   is banned (block mode). Beyond "account_attempts" failures on the
    |   same identifier, all IPs combined (credential stuffing), the incident
    |   is logged and the BruteForceDetected event dispatched (no ban: the
    |   IPs vary).
    |
    | - "not_found": a client receiving more than "max" 404 responses within
    |   "decay_seconds" seconds is scanning the site: it is banned (block
    |   mode).
    |
    | In "detect" mode, abuse is only logged.
    |
    */

    'abuse' => [
        'brute_force' => [
            'enabled' => (bool) env('PARRY_BRUTE_FORCE', true),
            'ip_attempts' => (int) env('PARRY_BRUTE_FORCE_IP_ATTEMPTS', 10),
            'account_attempts' => (int) env('PARRY_BRUTE_FORCE_ACCOUNT_ATTEMPTS', 20),
            'decay_minutes' => 10,
        ],
        'not_found' => [
            'enabled' => (bool) env('PARRY_NOT_FOUND_SCAN', true),
            'max' => (int) env('PARRY_NOT_FOUND_MAX', 30),
            'decay_seconds' => 60,
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Allowed hosts (Host header injection)
    |--------------------------------------------------------------------------
    |
    | List of the hosts served by the application (wildcards allowed:
    | "*.example.com"). A request whose Host or X-Forwarded-Host header is
    | not in the list is reported (PROTO-010, blocking): this is the
    | technique used to poison password reset links.
    |
    | Empty = check disabled. Remember to include the admin domain.
    |
    */

    'hosts' => [
        'allowed' => array_values(array_filter(array_map('trim', explode(',', (string) env('PARRY_ALLOWED_HOSTS', ''))))),
    ],

    /*
    |--------------------------------------------------------------------------
    | Logging
    |--------------------------------------------------------------------------
    |
    | Parry registers a "parry" channel (daily driver, one JSON line per
    | event). If the application already defines a "parry" channel in
    | config/logging.php, that one is used.
    |
    | "redact": key fragments whose value is always redacted in the logs
    | (case-insensitive substring match: "password" also redacts
    | "new_password"). Payment card numbers (valid Luhn checksum) are
    | redacted automatically.
    |
    | "banned_requests": log every request from a banned or blocklisted IP
    | (disabled by default so that a persistent attacker cannot fill the
    | disk; those requests are still counted in the statistics). The ban
    | itself is always logged.
    |
    */

    'logging' => [
        'channel' => env('PARRY_LOG_CHANNEL', 'parry'),

        'path' => env('PARRY_LOG_PATH'), // default: storage/logs/parry.log

        'days' => (int) env('PARRY_LOG_DAYS', 30),

        'levels' => [
            'detected' => 'warning',
            'blocked' => 'error',
            'banned' => 'error',
            'rate_limited' => 'notice',
            'error' => 'critical',
        ],

        'redact' => [
            'password', 'passwd', 'pwd', 'token', 'api_key', 'apikey', 'secret',
            'authorization', 'cookie', 'session', 'xsrf', 'csrf',
            'card', 'cc_number', 'cvv', 'cvc', 'iban', 'bic',
        ],

        'max_excerpt_length' => 200,

        'banned_requests' => (bool) env('PARRY_LOG_BANNED_REQUESTS', false),
    ],

    /*
    |--------------------------------------------------------------------------
    | Cache
    |--------------------------------------------------------------------------
    |
    | All of Parry's state (bans, statistics, recent incidents) lives in the
    | cache. "store" set to null = the application's default cache store
    | (file, database, redis…). Redis is recommended: with the "database"
    | store, checking bans costs one SQL query per HTTP request.
    |
    | "php artisan cache:clear" (and "optimize:clear") flushes the default
    | store, Parry's state included. Give Parry its own store, on its own
    | Redis connection, so that deployments keep it (see the README); after a
    | flush, "php artisan parry:import-logs" rebuilds it from the logs.
    |
    */

    'cache' => [
        'store' => env('PARRY_CACHE_STORE'),
        'prefix' => env('PARRY_CACHE_PREFIX', 'parry:'),
    ],

    /*
    |--------------------------------------------------------------------------
    | Statistics
    |--------------------------------------------------------------------------
    |
    | No write happens on a clean request, except for the total request
    | counter, sampled at "sample_rate" (0.01 = 1%) and then extrapolated.
    |
    | Bucket retention: minute (2 hours), hour (7 days), day (90 days).
    |
    | "driver": "auto" (Redis strategy — sorted sets, pipeline — when the
    | store is Redis, generic otherwise), "cache" (generic forced) or
    | "redis".
    |
    | Tops (IPs, rules, paths): capped at "top_size" items per bucket. With
    | the generic strategy, counters are exact but the item index is best
    | effort (no lock).
    |
    */

    'stats' => [
        'enabled' => (bool) env('PARRY_STATS', true),
        'driver' => env('PARRY_STATS_DRIVER', 'auto'),
        'sample_rate' => (float) env('PARRY_STATS_SAMPLE_RATE', 0.01),
        'top_size' => 100,
        'recent_size' => 500,
        'retention' => [
            'minute' => 120,        // minutes
            'hour' => 7 * 24,       // hours
            'day' => 90,            // days
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Block response
    |--------------------------------------------------------------------------
    |
    | Neutral page (no mention of Parry) that only shows the incident id. Its
    | texts follow the application locale (English and French provided).
    | Publish the view or the translations to customize them:
    |
    |     php artisan vendor:publish --tag=parry-views
    |     php artisan vendor:publish --tag=parry-translations
    |
    */

    'response' => [
        'status' => 403,
        'view' => 'parry::block',
    ],

    /*
    |--------------------------------------------------------------------------
    | Administration interface
    |--------------------------------------------------------------------------
    |
    | Access is protected by "middleware" AND by the "viewParry" Gate, to be
    | defined by the application (allowed by default in the local
    | environment). The "auth" middleware assumes a "login" route; without
    | an authentication system, use PARRY_ADMIN_MIDDLEWARE=web and protect
    | access with the Gate (and/or a dedicated domain):
    |
    |     Gate::define('viewParry', fn ($user) => $user->isAdmin());
    |
    | "polling": interval (seconds) of the dashboard auto-refresh, which can
    | be enabled from the interface (0 = option hidden).
    |
    | The admin uses no external resource; its CSS and JS are served by the
    | package ("{path}/assets/…" route), behind the same authentication.
    |
    */

    'admin' => [
        'enabled' => (bool) env('PARRY_ADMIN_ENABLED', true),
        'path' => env('PARRY_ADMIN_PATH', 'parry'),
        'domain' => env('PARRY_ADMIN_DOMAIN'),
        'middleware' => array_values(array_filter(array_map('trim', explode(',', (string) env('PARRY_ADMIN_MIDDLEWARE', 'web,auth'))))),
        'polling' => (int) env('PARRY_ADMIN_POLLING', 30),
    ],

    /*
    |--------------------------------------------------------------------------
    | Origin of IP addresses
    |--------------------------------------------------------------------------
    |
    | Shown in the details of an incident, looked up only when an
    | administrator opens it.
    |
    | "rdap": owner of the network, from the public Internet registries (RIPE,
    | ARIN…). The address is sent to them; the answer is cached for 7 days.
    |
    | Location and operator: GeoLite2 databases, read locally. They need
    | "composer require maxmind-db/reader" and are downloaded with
    | "php artisan parry:update-geoip", using the account ID and the license
    | key of a (free) MaxMind account.
    |
    | "city_database", "asn_database": other paths for the databases
    | (default: storage/app/parry).
    |
    */

    'ip_origin' => [
        'rdap' => (bool) env('PARRY_IP_RDAP', true),
        'maxmind_account_id' => env('MAXMIND_ACCOUNT_ID'),
        'maxmind_license_key' => env('MAXMIND_LICENSE_KEY'),
        'city_database' => env('PARRY_GEOIP_CITY'),
        'asn_database' => env('PARRY_GEOIP_ASN'),
    ],

];
