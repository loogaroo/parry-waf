<p align="center"><img src="https://raw.githubusercontent.com/loogaroo/parry-waf/main/resources/brand/parry-mark.svg" width="96" height="96" alt="Parry"></p>

# Parry — WAF for Laravel

[![Latest version](https://img.shields.io/packagist/v/loogaroo/parry-waf)](https://packagist.org/packages/loogaroo/parry-waf)
[![Downloads](https://img.shields.io/packagist/dt/loogaroo/parry-waf)](https://packagist.org/packages/loogaroo/parry-waf)
[![PHP version](https://img.shields.io/packagist/dependency-v/loogaroo/parry-waf/php)](https://packagist.org/packages/loogaroo/parry-waf)
[![License](https://img.shields.io/packagist/l/loogaroo/parry-waf)](LICENSE)
[![Tests](https://github.com/loogaroo/parry-waf/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/loogaroo/parry-waf/actions/workflows/tests.yml)
[![Static analysis](https://github.com/loogaroo/parry-waf/actions/workflows/static-analysis.yml/badge.svg?branch=main)](https://github.com/loogaroo/parry-waf/actions/workflows/static-analysis.yml)
[![Code style](https://github.com/loogaroo/parry-waf/actions/workflows/code-style.yml/badge.svg?branch=main)](https://github.com/loogaroo/parry-waf/actions/workflows/code-style.yml)
[![Security audit](https://github.com/loogaroo/parry-waf/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/loogaroo/parry-waf/actions/workflows/security.yml)
[![Coverage](https://img.shields.io/badge/coverage-%E2%89%A5%2090%25-brightgreen)](https://github.com/loogaroo/parry-waf/actions/workflows/tests.yml)

Parry is a web application firewall (WAF) for Laravel 12 and 13. It inspects every request before your application, detects common attacks (OWASP Top 10) through *anomaly scoring*, blocks or logs them, bans repeat offenders, limits flooding, and ships an admin interface with no front-end dependency.

> **Defense in depth, not a replacement.** Parry does not replace input validation, prepared statements (Eloquent, Query Builder), Blade escaping or security updates. It is an extra layer that stops scanner noise and part of the known attacks; a vulnerable application stays vulnerable to an attack that no signature recognizes.

![Parry dashboard: analyzed requests, detections, blocked requests and bans](https://raw.githubusercontent.com/loogaroo/parry-waf/main/art/dashboard.png)

## Contents

- [Features](#features)
- [Screenshots](#screenshots)
- [Requirements](#requirements)
- [Installation](#installation)
- [Going live: detect, then block](#going-live-detect-then-block)
- [Configuration](#configuration)
- [Exclusions](#exclusions)
- [Rules](#rules)
- [IPs, bans and flood protection](#ips-bans-and-flood-protection)
- [Logging](#logging)
- [Statistics and cache](#statistics-and-cache)
- [Admin interface](#admin-interface)
- [Events](#events)
- [Artisan commands](#artisan-commands)
- [Performance](#performance)
- [Limitations](#limitations)
- [Package development](#package-development)
- [Security](#security)
- [License](#license)

## Features

- **20 rule categories, 137 signatures** with stable identifiers (`SQLI-001`, `XSS-002`…): SQL injection, XSS, path traversal / LFI, RFI, command injection, PHP injection and serialized objects, SSRF, XXE, CRLF injection, template injection (SSTI), server-side includes, LDAP injection, NoSQL injection, Log4Shell (JNDI), dangerous file uploads, spreadsheet formulas, unsigned JWTs, scanners, sensitive file probes, protocol anomalies.
- **Anti-evasion normalization**: bounded recursive URL-decode, HTML entities, null bytes, SQL comments, Unicode NFKC (with `ext-intl`).
- **Anomaly scoring** with a threshold, critical rules, paranoia levels 1 to 4, `off` / `detect` / `block` modes.
- **Measured with public benchmarks**: 96% of GoTestWAF attacks blocked excluding Base64-encoded payloads ([details](benchmarks/GOTESTWAF.md)); 99.2% of one million recorded legitimate requests accepted and 92% of attacks blocked with the WAF Comparison Project ([details](benchmarks/WCP.md)).
- **Built for French-language applications**: no false positive at level 1 on apostrophes, sentences containing "select", "union", "or"…, e-mails, URLs, Markdown, JSON, phone numbers and amounts.
- **IPs**: allowlist and blocklist (IPv4, IPv6, CIDR), bans stored in the cache (IPv6 per /64 network), progressive automatic bans, flood protection (RateLimiter).
- **Behavioral abuse**: login brute force, credential stuffing, 404 scanning; Host header check.
- **Anti-bypass**: overlong values are inspected at their start and end, overly nested content is inspected as a block, and any incomplete inspection is reported.
- **Configuration audit** (`parry:audit`): debug mode in production, exposed tools, cookies, sensitive files.
- **Dedicated log**: one JSON line per event, sensitive values masked.
- **Statistics in the cache**, no table: counters, top lists, recent incidents (Redis-optimized).
- **Admin** without npm or CDN: dashboard, incidents, top lists, IPs, logs, configuration, payload tester.
- **Laravel events** and **artisan commands**.
- **Overhead < 0.5 ms** at p95 on a 20-field form; an internal WAF exception never breaks the request.

## Screenshots

Demo data. The admin is served by the package: nothing to build or publish.

**Incident details**: the request, the origin of the IP and the rules that matched.

![Incident details](https://raw.githubusercontent.com/loogaroo/parry-waf/main/art/incident.png)

**Rule explanations**: what each rule detects, an example, the possible consequences and the usual false positives.

![Explanation of the SQLI-002 rule](https://raw.githubusercontent.com/loogaroo/parry-waf/main/art/rule.png)

**Logs**: one JSON line per event, with links to the incident and filters by IP or rule.

![Logs](https://raw.githubusercontent.com/loogaroo/parry-waf/main/art/logs.png)

## Requirements

- PHP 8.2 to 8.5 (Laravel 13 requires PHP 8.3 or later);
- Laravel 12 or 13;
- a persistent cache store: the application's default one (`redis` recommended; `file` and `database` work);
- `ext-intl` recommended (Unicode normalization), `ext-redis` or `predis/predis` for the Redis strategy.

## Installation

> Step-by-step guide: [INSTALL.md](INSTALL.md).

```bash
composer require loogaroo/parry-waf
php artisan parry:install
```

`parry:install` publishes `config/parry.php`, checks the cache store and the log channel, and prints the snippet to add to `bootstrap/app.php`:

```php
->withMiddleware(function (Middleware $middleware): void {
    $middleware->prepend(\Loogaroo\Parry\Http\Middleware\ParryMiddleware::class);
})
```

The middleware must sit at the **top** of the global stack, to inspect the request before the rest of the application. Alternatively, `PARRY_AUTO_REGISTER=true` registers it from the service provider.

Parry starts in **`detect`** mode: it logs without blocking anything. See [Going live](#going-live-detect-then-block).

## Going live: detect, then block

1. **Deploy in `detect`** (default, `PARRY_MODE=detect`): nothing is blocked, everything is logged.
2. **Watch for one to two weeks**: admin (`/parry`), `php artisan parry:stats --period=7d`, `storage/logs/parry-*.log`.
3. **Handle false positives**: targeted exclusions (rich editor field, webhook), disabled rule (`rules.disabled`), a higher threshold if needed.
4. **Switch to `block`**: `PARRY_MODE=block`. Automatic bans and flood protection start blocking.
5. **Monitor**: hook a notification onto the [events](#events).

`PARRY_MODE=off` disables Parry without uninstalling it.

## Configuration

The whole configuration lives in `config/parry.php`, with comments. Main environment variables:

| Variable | Default | Purpose |
|---|---|---|
| `PARRY_MODE` | `detect` | `off`, `detect` (logs) or `block` |
| `PARRY_BLOCK_THRESHOLD` | `5` | Score from which a request is blocked |
| `PARRY_PARANOIA_LEVEL` | `1` | 1 to 4; above 1, more rules and more false positives |
| `PARRY_FAIL_OPEN` | `true` | Internal WAF error: let through (`true`) or block |
| `PARRY_AUTO_REGISTER` | `false` | Register the middleware automatically |
| `PARRY_CACHE_STORE` | default store | Parry's cache store (`redis` recommended) |
| `PARRY_IP_ALLOWLIST` / `PARRY_IP_BLOCKLIST` | — | Comma-separated IP/CIDR lists |
| `PARRY_AUTO_BAN`, `PARRY_AUTO_BAN_THRESHOLD`, `PARRY_BAN_MINUTES` | `true`, `5`, `60` | Automatic bans |
| `PARRY_LOG_CHANNEL`, `PARRY_LOG_DAYS` | `parry`, `30` | Logging |
| `PARRY_STATS`, `PARRY_STATS_SAMPLE_RATE` | `true`, `0.01` | Statistics, request counter sampling |
| `PARRY_ADMIN_ENABLED`, `PARRY_ADMIN_PATH`, `PARRY_ADMIN_DOMAIN` | `true`, `parry`, — | Admin interface |
| `PARRY_ADMIN_MIDDLEWARE` | `web,auth` | Admin middleware |
| `PARRY_ALLOWED_HOSTS` | — | Allowed hosts (Host header check), comma-separated |
| `PARRY_IPV6_PREFIX` | `64` | IPv6 prefix for bans and counters (128 = exact address) |
| `PARRY_BRUTE_FORCE`, `PARRY_BRUTE_FORCE_IP_ATTEMPTS`, `PARRY_BRUTE_FORCE_ACCOUNT_ATTEMPTS` | `true`, `10`, `20` | Login brute force |
| `PARRY_NOT_FOUND_SCAN`, `PARRY_NOT_FOUND_MAX` | `true`, `30` | 404 scanning (per minute) |

Inspected sizes are capped (8 KB per value, 64 KB per request by default); the content of uploaded files is never read, only their names.

**Headers**: by default every header is inspected (`inspection.headers = ['*']`), except those in `inspection.header_exclusions`: tokens and credentials (`authorization`, `cookie`, `x-csrf-token`…) and technical browser headers (`accept*`, `sec-*`, `if-*`…). If a header specific to your infrastructure triggers false positives, add it to that list.

So that an attacker cannot hide a payload behind padding, an overlong value is inspected **at its start and end**, content beyond the maximum depth is inspected as a block, and any incomplete inspection adds the `PROTO-009` signature (score 2, once per request: reported, but not enough to block on its own). On the sensitive paths listed in `inspection.strict_paths` (e.g. `login`, `api/*`), an incomplete inspection blocks immediately. A legitimately long field (article, rich editor) is excluded like any other: `['parameters' => ['content'], 'rules' => ['PROTO-009']]`.

**Block page**: the 403 and 429 pages are neutral (no mention of Parry) and translated with Laravel's translator, following the application locale. English and French are provided; publish them with `php artisan vendor:publish --tag=parry-translations` to edit them or add a language.

## Exclusions

```php
'exclusions' => [
    // Paths that are not inspected (Str::is syntax, no leading "/").
    'paths' => ['stripe/webhook', 'api/internal/*'],

    // Route names that are not inspected.
    'routes' => ['cashier.webhook'],

    // Fine-grained exclusions: a parameter, a category or a rule, optionally on some paths.
    'parameters' => [
        // Rich-editor HTML allowed in the "content" field of posts.
        ['paths' => ['admin/posts/*'], 'parameters' => ['content', 'blocks.*.html'], 'categories' => ['xss']],
        // A specific rule on a search field.
        ['parameters' => ['q'], 'rules' => ['SQLI-011']],
        // All rules on a header, for one route.
        ['routes' => ['import.csv'], 'parameters' => ['header.user-agent']],
    ],
],

'rules' => [
    'disabled' => ['PROBE-008'],   // global deactivation by identifier
],
```

- Parameter names accept dot notation and wildcards; a full target name (`body.content`, `header.user-agent`) works too.
- Exclusions by route name require resolving the route in the global middleware (slight overhead, only when such exclusions exist).
- Parry's admin is always excluded from inspection (never from authentication).
- Static extensions (`css`, `js`, images, fonts) are skipped if the request reaches PHP.

Use the admin's **payload tester** (or `php artisan parry:test "value" --target=body`) to find out which rule reacts to a value before writing an exclusion.

### Livewire

Livewire (3 and 4) sends every component back to `livewire/update` (`livewire-{hash}/update` in Livewire 4) with its **snapshot**: a JSON document produced by the server and signed with `APP_KEY`. Inspected as raw text, it caused false positives: the JSON quotes before every value look like an injection breakout, and a large component exceeded the size limit (`PROTO-009`).

Parry recognizes these requests and checks the snapshot's signature itself, the same way Livewire does:

- **valid signature**: the snapshot is skipped, since its content comes from the server and was inspected when the browser first sent it. Only `memo.children`, which Livewire leaves out of the signature, is still inspected;
- **invalid signature** (forged snapshot, no `APP_KEY`): the snapshot is decoded and each value is inspected separately. Livewire rejects such a request anyway, but the attempt is still reported;
- `updates` (bound fields) and `calls` (method parameters) are always inspected, like a form.

A Livewire field is excluded like any other, with its full key:

```php
['paths' => ['livewire/update', 'livewire-*/update'], 'parameters' => ['components.*.updates.content'], 'categories' => ['xss']],
```

Custom update routes (prefix, tenant) are covered by `*/livewire/update`; other paths go in `inspection.livewire.paths`. `PARRY_LIVEWIRE=false` disables this handling.

## Rules

| Category | Prefix | Examples |
|---|---|---|
| SQL injection | `SQLI` | UNION SELECT, tautologies, stacked queries, time-based injections |
| XSS | `XSS` | script tags, event handlers, `javascript:` URIs |
| Path traversal / LFI | `LFI` | `../../`, system files, `php://filter` |
| Remote file inclusion | `RFI` | script URLs, `data://` and `phar://` wrappers, UNC paths |
| Command injection | `CMD` | `; ls`, `$(…)`, reverse shells, Shellshock |
| PHP injection | `PHP` | `<?php`, serialized `O:n:` objects, execution functions |
| SSRF | `SSRF` | cloud metadata, loopback, private networks, `gopher://` |
| XXE | `XXE` | external entities, billion laughs, XInclude |
| CRLF injection | `CRLF` | injected HTTP headers |
| Scanners | `SCAN` | sqlmap, nikto, nuclei, wpscan… (User-Agent) |
| File probes | `PROBE` | `.env`, `.git/`, `wp-admin`, `phpmyadmin`, backups, Telescope or Debugbar when not installed |
| Template injection | `SSTI` | `{{7*7}}`, Jinja internal objects, FreeMarker, Twig |
| Server-side includes | `SSI` | `<!--#exec`, `<!--#include` |
| LDAP injection | `LDAP` | `*(\|(objectclass=*))`, `)(&` |
| NoSQL injection | `NOSQL` | `$where`, `$ne`, `db.users.find()` |
| Log4Shell | `JNDI` | `${jndi:ldap://…}`, obfuscated forms |
| File upload | `UPLOAD` | `shell.php`, `photo.php.jpg`, `.htaccess` |
| Spreadsheet formula | `CSV` | `=cmd\|"/c calc"!A1`, `=WEBSERVICE(…)` in a future export |
| Forged token | `JWT` | JSON Web Token with `alg: none` |
| Protocol | `PROTO` | disallowed method, oversized body, exotic charset, incomplete inspection, disallowed host |

The full catalog (identifier, score, level, status) is shown in the admin, on the *Configuration* page: select a rule for its explanation, an example, the possible consequences and the usual false positives.

**Paranoia levels**: level 1 aims for zero false positives on normal French-language usage; levels 2 to 4 add broader signatures (generic HTTP clients, a lone `../`, chained SQL keywords…). Raise the level in `detect` mode first.

**Custom rules**: a class that extends `PatternRule` (or implements `Rule` / `RequestRule`), declared in `rules.custom`:

```php
namespace App\Waf;

use Loogaroo\Parry\Engine\Category;
use Loogaroo\Parry\Rules\PatternRule;
use Loogaroo\Parry\Rules\Signature;

final class LegacyApiRule extends PatternRule
{
    public function category(): Category
    {
        return Category::ProtocolAnomaly;
    }

    public function signatures(): array
    {
        return [new Signature('APP-001', '\bdebug=1\b', 5, description: 'Legacy API debug mode')];
    }

    protected function triggerKeywords(): array
    {
        return ['debug='];
    }
}
```

## IPs, bans and flood protection

### TrustProxies: check it

Parry identifies the client through `$request->ip()`. Behind a load balancer, a reverse proxy or **Cloudflare**, configure the trusted proxies, otherwise every request seems to come from the proxy (and an automatic ban would ban everyone):

```php
// bootstrap/app.php
->withMiddleware(function (Middleware $middleware): void {
    $middleware->trustProxies(at: ['10.0.0.0/8', '173.245.48.0/20' /* … Cloudflare ranges */]);
    $middleware->prepend(\Loogaroo\Parry\Http\Middleware\ParryMiddleware::class);
})
```

Only trust proxies you control (`at: '*'` only if the server can be reached through the proxy alone).

Parry runs before Laravel's `TrustProxies` middleware, so it applies that configuration itself before inspecting the request: the order of the two lines does not matter. An application subclass of `TrustProxies` is supported too. With several proxies in a row (CDN, then load balancer), declare **all** of them, otherwise the last undeclared one is taken for the client.

### Lists, bans and allowances

- `ip.allowlist` / `ip.blocklist` (config, IPv4/IPv6/CIDR): checked in memory. The blocklist applies in `detect` as well as in `block`.
- **Bans** (admin, `parry:ban`) and **temporary allowances** (admin): stored in the cache, one cache read per request. They only target single IPs; ranges go in the blocklist.
- **Automatic bans** (`block` mode): 5 requests blocked by the rules in 10 minutes → 60-minute ban, duration doubled on each repeat offense (remembered for 30 days), capped at 7 days. Detections below the blocking threshold are logged but never count towards a ban. Everything is configurable in `ip.auto_ban`.
- **IPv6**: an attacker usually controls a whole /64 network; bans, allowances, counters and flood protection therefore apply to the /64 (`ip.ipv6_prefix`). Banning an IPv6 address bans its /64; the admin and `parry:ban` also accept the `2001:db8:1:2::/64` notation.

### Behavioral abuse

Attacks that signatures cannot see, counted in the cache **only when they happen**:

- **Brute force**: Parry listens to Laravel's `Illuminate\Auth\Events\Failed` event. Beyond 10 failed logins in 10 minutes from one IP, that IP is banned. Beyond 20 failures on the same identifier, across all IPs (*credential stuffing*), the incident is logged and the `BruteForceDetected` event is dispatched — the identifier only appears masked (`zo***@example.com`). Works with any authentication that dispatches this event (Breeze, Jetstream, Fortify, `Auth::attempt`).
- **404 scanning**: a client that receives more than 30 404 responses in one minute is banned (it is looking for files or routes).

In `detect` mode, these abuses are logged without a ban. Settings: `abuse.brute_force`, `abuse.not_found`.

### Host header

List the hosts served by the application:

```dotenv
PARRY_ALLOWED_HOSTS=example.com,*.example.com
```

A request whose `Host` or `X-Forwarded-Host` header is not in the list is blocked (`PROTO-010`): this is the technique that poisons password reset links sent by e-mail. The check is disabled while the list is empty; do not forget the admin domain if it is separate.

### Flood protection

```php
'flood' => [
    'per_ip' => ['max' => 300, 'decay' => 60],     // all requests, per IP (null = disabled)
    'global' => null,
    'groups' => [
        'auth' => ['paths' => ['login', 'password/*'], 'methods' => ['POST'], 'max' => 10, 'decay' => 60],
    ],
],
```

Beyond the limit: a 429 response with `Retry-After` (`block` mode), logging only (`detect` mode). Each active limit costs one cache write per matching request: by default, only the `auth` group is active.

## Logging

Parry registers a `parry` channel (`daily` driver, `storage/logs/parry-YYYY-MM-DD.log`, 30 days), unless your `config/logging.php` already defines one. One JSON line per event:

```json
{"timestamp":"2026-11-29T15:47:12.384+01:00","incident_id":"01JDZ8K3Q7M2X9TB4N6V0RCHWS","action":"blocked","mode":"block","reason":"rules","ip":"203.0.113.47","method":"GET","path":"/products","route":"products.show","user_agent":"sqlmap/1.7","user_id":null,"score":5,"threshold":5,"rules":["SQLI-001"],"categories":["sqli"],"matches":[{"rule":"SQLI-001","category":"sqli","score":5,"target":"query.id","excerpt":"union select password from"}],"level":"error"}
```

- Actions: `detected`, `blocked`, `banned`, `unbanned`, `rate_limited`, `error`; level configurable per action (`logging.levels`).
- **Redaction**: values of keys containing `password`, `token`, `secret`, `cookie`, `card`, `iban`… (`logging.redact` list) and valid payment card numbers (Luhn). Excerpts are truncated to 200 characters.
- **Anti-injection**: line breaks and control characters are escaped; a line cannot forge another one.
- Logging happens **after the response is sent** (`terminate`); the authenticated user appears if it was resolved during the request.
- Requests from an already banned IP are not logged by default (`logging.banned_requests`), so that a persistent attacker cannot fill the disk; they are still counted. The ban itself is always logged. As a consequence, the identifier shown to a banned visitor is not found in the log; search by IP.

## Statistics and cache

No table: all of Parry's state (bans, statistics, recent incidents) lives in the cache.

| Store | Bans | Statistics | Recommendation |
|---|---|---|---|
| `redis` | 1 Redis read per request | hashes and sorted sets, 1 round trip per incident | **recommended** |
| `file` | 1 file read | counters not strictly atomic under heavy concurrency; ~10 ms of work per incident, after the response | fine for a small site |
| `database` | **1 SQL query per HTTP request** | atomic counters (transactions) | avoid: `PARRY_CACHE_STORE=redis` or `file` |
| `array` | state lost on every request | — | tests only |

- Counters per minute (2 h), hour (7 d) and day (90 d); IP / rule / path top lists capped at 100 items per slice; last 500 incidents.
- The analyzed request counter is **sampled** (1% by default) then extrapolated: no cache write happens for a clean request outside the sample.
- `php artisan parry:clear-stats` clears statistics and recent incidents (bans are kept).

### Keeping the state across deployments

`php artisan cache:clear` — also run by `optimize:clear` — flushes the default cache store. With Redis, it empties the whole Redis database of that store: if Parry shares it, statistics, recent incidents **and bans** are lost on every deployment that runs it.

**Recommended: a dedicated store** on its own Redis connection (another database index), which `cache:clear` does not touch:

```php
// config/database.php, in 'redis'
'parry' => [
    'url' => env('REDIS_URL'),
    'host' => env('REDIS_HOST', '127.0.0.1'),
    'username' => env('REDIS_USERNAME'),
    'password' => env('REDIS_PASSWORD'),
    'port' => env('REDIS_PORT', '6379'),
    'database' => env('REDIS_PARRY_DB', '2'),
],

// config/cache.php, in 'stores'
'parry' => [
    'driver' => 'redis',
    'connection' => 'parry',
    'lock_connection' => 'parry',
],
```

```dotenv
PARRY_CACHE_STORE=parry
```

Also make sure Redis persists its data (RDB or AOF), otherwise a Redis restart loses it all the same.

**Rebuilding from the logs.** When the state was lost anyway (flush, Redis restart, migration), the log files hold everything needed to rebuild it:

```bash
php artisan parry:import-logs              # files of the parry channel, within the statistics retention
php artisan parry:import-logs --days=7     # only the last 7 days
php artisan parry:import-logs /backup/parry-2026-11-*.log   # explicit files (e.g. from other servers)
```

The command replays each logged event in its original time bucket and **replaces** the current statistics and recent incidents (running it twice gives the same result). It also restores the bans that are still active, with their expiration, and the repeat-offense memory (`--no-bans` to skip that); an IP that already has a state in the cache is left alone. What the logs do not contain cannot be rebuilt: the analyzed request counter (sampled, starts again from zero), requests from banned IPs unless `logging.banned_requests` is on, and temporary allowances. With several servers sharing one cache, pass the log files of every server.

## Admin interface

Available at `/parry` (`PARRY_ADMIN_PATH`, or a dedicated domain with `PARRY_ADMIN_DOMAIN`). Seven screens: dashboard, incidents, top lists, IPs and bans, logs, configuration, payload tester. No external resource (no CDN, no web font); automatic light/dark theme; usable on mobile.

**Access**: `PARRY_ADMIN_MIDDLEWARE` middleware (default `web,auth`) **and** the `viewParry` Gate, like Horizon and Telescope. In the `local` environment access is open; elsewhere, without a defined Gate, it is denied.

```php
// app/Providers/AppServiceProvider.php
use Illuminate\Support\Facades\Gate;

public function boot(): void
{
    Gate::define('viewParry', fn ($user) => in_array($user->email, ['admin@example.com'], true));
}
```

The `auth` middleware assumes a `login` route. Without an authentication system, use `PARRY_ADMIN_MIDDLEWARE=web` and a suitable Gate (the Gate then receives `null` for a guest: declare the parameter as `?User $user` to allow it explicitly, otherwise access is denied).

Security: strict CSP with a nonce, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy`, CSRF on every action, data escaped everywhere (logged payloads are attacks). The admin is not inspected by the WAF and therefore stays reachable from a banned IP (useful to unban yourself); it remains protected by the middleware and the Gate.

### Origin of IP addresses

The details of an incident show where its IP comes from. The lookup only happens when an administrator opens the incident, never while a request is inspected.

- **Owner of the network, range, country and abuse contact**: from the public Internet registries (RIPE, ARIN, APNIC…) over RDAP. The server sends them the address over HTTPS and caches the answer for 7 days; private addresses are never sent. `PARRY_IP_RDAP=false` disables it.
- **Approximate location and operator** (optional): from MaxMind's GeoLite2 databases, read locally. Create a [free MaxMind account](https://www.maxmind.com/en/geolite2/signup), generate a license key and add both values to `.env` (never commit them):

  ```dotenv
  MAXMIND_ACCOUNT_ID=123456
  MAXMIND_LICENSE_KEY=your_license_key
  ```

  Then install the reader and download the databases:

  ```bash
  composer require maxmind-db/reader
  php artisan parry:update-geoip
  ```

  MaxMind updates them twice a week. To keep them current, in `routes/console.php`:

  ```php
  Schedule::command('parry:update-geoip')->weekly();
  ```

  The files go to `storage/app/parry`. If `geoipupdate` already maintains them on the server, set `PARRY_GEOIP_CITY` and `PARRY_GEOIP_ASN` to their paths instead.

## Events

| Event | When |
|---|---|
| `Loogaroo\Parry\Events\AttackDetected` | one or more rules matched (blocked or not) |
| `Loogaroo\Parry\Events\RequestBlocked` | a request was blocked by the rules (requests from banned IPs only with `logging.banned_requests`) |
| `Loogaroo\Parry\Events\IpBanned` | an IP was banned (automatically, from the admin or the console) |
| `Loogaroo\Parry\Events\BruteForceDetected` | too many failed logins, per IP (`scope = ip`) or on one account (`scope = account`) |

They are dispatched after the response is sent, are serializable (queued listeners are possible), and a failing listener never breaks the request. Parry sends no notification itself:

```php
use Illuminate\Support\Facades\Event;
use Loogaroo\Parry\Events\IpBanned;

Event::listen(IpBanned::class, function (IpBanned $event): void {
    Notification::route('slack', config('services.slack.security'))
        ->notify(new IpBannedNotification($event->ip, $event->ban->reason));
});
```

## Artisan commands

| Command | Purpose |
|---|---|
| `parry:install {--force}` | publishes the configuration, checks the cache and the log, prints the middleware snippet |
| `parry:status` | status: mode, rules, middleware, cache, log, admin, invalid entries |
| `parry:audit {--production}` | security audit of the application (debug, exposed tools, cookies, public files, Parry); non-zero exit code on a blocking issue, usable in CI |
| `parry:stats {--period=24h} {--top=5}` | statistics (`1h`, `24h`, `7d`, `30d`) |
| `parry:ban {ip} {--minutes=} {--reason=}` | bans an IP |
| `parry:unban {ip}` | lifts a ban or a temporary allowance |
| `parry:bans` | lists active bans and allowances |
| `parry:test {payload} {--target=query} {--paranoia=}` | shows the rules that match a value, without logging |
| `parry:clear-stats {--force}` | clears statistics and recent incidents |
| `parry:import-logs {files?*} {--days=} {--no-bans} {--force}` | rebuilds statistics, recent incidents and active bans from the log files |
| `parry:update-geoip {--force}` | downloads the GeoLite2 databases (location and operator of IP addresses) |

## Performance

Overhead measured by `benchmarks/run.php` (time spent in the middleware, 10,000 iterations, PHP 8.4 in Sail on Apple Silicon, opcache disabled):

| Scenario | array | file | database | redis |
|---|---|---|---|---|
| **20-field form (POST, clean) — p95** | 0.37 ms | 0.42 ms | 0.45 ms | 0.43 ms |
| Simple page (GET) — p95 | 0.20 ms | 0.29 ms | 0.25 ms | 0.37 ms |
| JSON API (POST) — p95 | 0.22 ms | 0.32 ms | 0.27 ms | 0.33 ms |
| Blocked SQLi attack — p95 | 0.40 ms | 0.83 ms | 0.57 ms | 0.49 ms |
| Banned IP (refused without inspection) — p95 | 0.25 ms | 0.66 ms | 0.45 ms | 0.35 ms |

Target: under 1 ms at p95 on the reference request (20-field form). Logging and statistics run after the response is sent (`terminate()`) and only on an incident; with the `file` store, an incident costs about ten milliseconds of worker time there (Redis: under 1 ms).

```bash
vendor/bin/sail php benchmarks/run.php --iterations=10000 --store=array,file,database,redis
```

## Limitations

- **Measured coverage**: with GoTestWAF, 96% of plain or URL-encoded attacks are blocked; Base64-encoded payloads are not decoded (like OWASP CRS by default); a value made only of letters, digits, `.`, `-`, `_` and `@` (identifier, e-mail) is not inspected, as an optimization, except file names and JSON Web Tokens.
- **Signatures**: Parry recognizes known patterns. A novel attack, a logic flaw (IDOR, access control) or an injection in a format that is not inspected goes undetected.
- **Inspected content**: path, query, body (form, JSON, XML/raw text), parameter names, cookies, selected headers, file names. Not the content of uploaded files nor binary bodies. Beyond the size limits, the middle of a very long value is not inspected: this is reported (`PROTO-009`) and blocks on strict paths.
- **Encrypted cookies**: the global middleware runs before `EncryptCookies`; cookies encrypted by Laravel are inspected in their encrypted form (to no effect), the others in plain text.
- **User**: the global middleware runs before the session; the `user_id` is only known in the logs if authentication was resolved during the request.
- **False positives**: level 1 is calibrated on a corpus of French text; rich editor, code or configuration fields need exclusions (including when they are Livewire fields, see [Livewire](#livewire)).
- **`database` store**: one SQL query per HTTP request (ban check).
- **Dynamic bans**: single IPs (IPv4) or /64 networks (IPv6); other ranges go in the configuration blocklist.
- **Brute force**: relies on the `Auth\Events\Failed` event; a custom authentication that does not dispatch it is not covered.
- **Statistics**: with the generic strategy, top lists are best effort under heavy concurrency (exact counters, lock-free index); the request counter is an estimate (sampling).
- **Cache flushes**: `cache:clear` on a store shared with Parry erases bans and statistics; use a dedicated store, or rebuild with `parry:import-logs`.
- **Octane / long-running workers**: rules and configuration are read once per worker; restart workers after a configuration change.

## Package development

The development environment uses [Laravel Sail](https://laravel.com/docs/sail) (PHP 8.4 and Redis).

First install (before `vendor/bin/sail` exists):

```bash
cp .env.example .env
docker run --rm -u "$(id -u):$(id -g)" -v "$(pwd):/var/www/html" -w /var/www/html \
    laravelsail/php84-composer:latest composer install
```

Day to day:

```bash
vendor/bin/sail up -d
vendor/bin/sail composer test               # Pest (unit, feature, admin)
vendor/bin/sail composer analyse            # Larastan level 8
vendor/bin/sail composer format             # Pint (-- --test to check only)
vendor/bin/sail php benchmarks/run.php      # benchmarks
```

Admin preview with demo data (Testbench workbench, admin without authentication locally):

```bash
vendor/bin/sail artisan parry:demo-seed --count=400
open http://localhost:8090/parry
```

Independent measurement with [GoTestWAF](https://github.com/wallarm/gotestwaf): `benchmarks/gotestwaf.sh` (results and analysis in [benchmarks/GOTESTWAF.md](benchmarks/GOTESTWAF.md)), and with the [WAF Comparison Project](https://github.com/openappsec/waf-comparison-project): `php benchmarks/wcp.php` ([benchmarks/WCP.md](benchmarks/WCP.md)).

Another PHP version can be tested through `PARRY_PHP_VERSION` in `.env` (8.2 to 8.5), then `vendor/bin/sail build`. The CI runs the tests on PHP 8.2 to 8.5 with Laravel 12 and 13, checks a minimum coverage of 90%, and runs PHPStan, Pint and `composer audit`.

Layout: `src/Engine` (engine), `src/Rules` (rules), `src/Ip`, `src/RateLimit`, `src/Logging`, `src/Stats`, `src/Admin`, `src/Console`, `src/Events`; test corpus in `tests/Fixtures/attacks.php` and `tests/Fixtures/legitimate.php` (French data on purpose).

## Security

Found a vulnerability or a bypass? See [SECURITY.md](SECURITY.md); please do not open a public issue.

## License

MIT, see [LICENSE](LICENSE).
