# Changelog

All notable changes to Parry are recorded here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres to [Semantic Versioning](https://semver.org/).

## [0.2.0] - 2026-12-21

### Added
- File uploads: executable files, double extensions and server configuration files are blocked (`UPLOAD-001` to `003`). Applications that receive source code must exclude the field.
- Spreadsheet formulas that start a program or call a remote address (`CSV-001`, `CSV-002`).
- JSON Web Tokens without signature (`JWT-001`), including in the `Authorization` header, of which only the token header is inspected.
- Telescope, Horizon, Debugbar, Clockwork and Ignition addresses when the tool is not installed (`PROBE-010`).
- Disguised system paths (`LFI-007`), bare SQL conditions and queries (`SQLI-018`), more shell and Shellshock variants.
- WAF Comparison Project benchmark: `benchmarks/wcp.php`.

### Fixed
- `PROTO-009` is scored once per request: several long values no longer block on their own.
- False positives on GraphQL queries, `javascript:void(0)` links in analytics cookies, multi-line text with "Location:" or "Host:", `&id&`, `/hudson…` pages and images followed by "?" (now `RFI-009`, score 3).
- File names and tokens made only of letters, digits, `.`, `-` and `_` were not inspected.

## [0.1.1] - 2026-12-21

- README: screenshots of the admin and status badges.
- CI: separate workflows for the tests, static analysis, code style and security audit; minimum coverage of 90%.
- Composer: more precise description and keywords.

## [0.1.0] - 2026-12-21

First release.

### Engine

- Global `ParryMiddleware`: `off` / `detect` / `block` modes, fail open by default (an internal exception never breaks the request), application exceptions never caught, manual (`bootstrap/app.php`) or automatic (`PARRY_AUTO_REGISTER`) registration.
- Single extraction of targets (path, query, form/JSON/raw body, parameter names, cookies, selected headers, uploaded file names), size limits per value and per request, bounded depth; file contents never read.
- Anti-evasion normalization: bounded recursive URL-decode (3 passes), null bytes, HTML entities (including double-encoded ones), Unicode NFKC (`ext-intl`), lowercase, SQL comments, whitespace; bounded memoization.
- Anomaly scoring: threshold, critical rules, paranoia levels 1 to 4, early exit.
- Signatures combined into a single regex per rule (`(*MARK)`), prefilters compiled into "gate" regexes and combined per source; ReDoS protection (backtracking limit, PCRE errors fail open or fail closed).
- Exclusions by path, route name, parameter (category or rule), static extension; admin always excluded.
- Neutral block response (403 or 429, HTML or JSON) containing only the incident identifier (ULID), customizable (`vendor:publish --tag=parry-views`) and translated (English and French, `--tag=parry-translations`).

### Rules

- 17 categories, 127 signatures with stable identifiers: SQL injection, XSS, path traversal / LFI, RFI, command injection, PHP injection and serialized objects, SSRF, XXE, CRLF injection, template injection, server-side includes, LDAP injection, NoSQL injection, Log4Shell, scanner user agents, sensitive file probes, protocol anomalies.
- Custom rules (`rules.custom`) and deactivation by identifier (`rules.disabled`).
- Test corpus: 15 to 28 attack payloads per category (encoded and obfuscated variants), 100% detected at level 1; 88 legitimate French-language cases, 0 false positives at level 1.

### IPs, bans, flood protection

- Allowlist and blocklist (IPv4, IPv6, CIDR, IPv4-mapped), checked in memory.
- Bans and temporary allowances in the cache (one read per request), automatic bans (N blocked requests in X minutes; detections below the blocking threshold do not count) with progressive durations for repeat offenders.
- Flood protection built on Laravel's RateLimiter: per-IP, global and per-path-group limits, 429 with `Retry-After`.

### Logging

- `parry` channel (daily) registered automatically; one JSON line per event (`detected`, `blocked`, `banned`, `unbanned`, `rate_limited`, `error`) with ISO 8601 timestamp, incident_id, IP, method, path, route, rules, categories, score, targets, excerpts, user agent, user, mode.
- Redaction of sensitive keys and card numbers (Luhn), truncated excerpts, protection against line injection, levels configurable per action.
- Written after the response is sent (`terminate`).

### Statistics

- In the cache, no table: counters per minute, hour and day, categories, capped IP / rule / path top lists, buffer of the last 500 incidents.
- Generic strategy (any store, lock-free) and Redis strategy (hashes, sorted sets, pipeline), picked automatically.
- Sampled and extrapolated request counter: no cache write on a clean request.

### Admin interface

- Seven screens: dashboard, incidents, top lists, IPs and bans, logs, configuration, payload tester.
- Dashboard categories, IPs and rules link to the matching incidents.
- Configuration: each rule opens an explanation with an example, the possible consequences, the effect of its score and the usual false positives.
- Logs: the incident id opens the incident details, the IP and the rules filter the file; a complete IP is matched exactly.
- Incident details in a dialog, with the origin of the IP: network owner and abuse contact (RDAP), location and operator (optional GeoLite2 databases, downloaded with `parry:update-geoip`).
- No front-end dependency nor external resource; vanilla CSS/JS served by the package; light/dark theme; responsive.
- Configurable middleware (`PARRY_ADMIN_MIDDLEWARE`) and `viewParry` Gate; strict CSP with a nonce, security headers, CSRF, systematic escaping.

### Commands and events

- `parry:install`, `parry:audit`, `parry:status`, `parry:stats`, `parry:ban`, `parry:unban`, `parry:bans`, `parry:test`, `parry:clear-stats`, `parry:import-logs`, `parry:update-geoip`.
- `parry:import-logs` rebuilds statistics (in their original time buckets), recent incidents, active bans and the repeat-offense memory from the JSON log files, after the cache was flushed; idempotent.
- Serializable events `AttackDetected`, `RequestBlocked`, `IpBanned`, `BruteForceDetected`.

### Hardening

- Anti-bypass: values longer than the limit are inspected at their start and end, content beyond the maximum depth is inspected as a block, and any incomplete inspection adds the `PROTO-009` signature, blocking on `inspection.strict_paths`.
- Reverse proxy: the application's `TrustProxies` configuration is applied before the inspection. Blocked requests were recorded, counted and banned under the proxy's IP.
- IPv6: bans, allowances, auto-ban counters and flood protection per /64 network (`ip.ipv6_prefix`).
- Login brute force (`Auth\Events\Failed` event): IP ban beyond the threshold, credential stuffing detection per identifier (hash and masked form only), `BruteForceDetected` event.
- 404 scanning: ban beyond N 404 responses per minute.
- Host and X-Forwarded-Host header check (`hosts.allowed`, `PROTO-010` signature).
- `parry:audit` command: debug mode, APP_KEY, HTTPS, session cookies, Debugbar, Telescope, Horizon, Pulse, Ignition, TrustProxies, sensitive files in `public/`, Parry configuration.

### Coverage (after the GoTestWAF benchmark)

- All headers inspected by default (`inspection.headers = ['*']`), with an exclusion list (tokens, technical browser headers).
- New categories: template injection (SSTI), server-side includes (SSI), LDAP injection, NoSQL injection, Log4Shell (JNDI).
- Added variants: XSS (event attributes outside a tag, JavaScript string breakouts, indirect calls, `document["cookie"]`, numeric entities without a semicolon), SQL (JSON and Oracle functions, concatenation in UNION), commands, Windows shares / UNC, UTF-7 XML and schema inclusions, injected SMTP/IMAP commands, YAML deserialization, out-of-band callback domains, OpenVAS and Nessus user agents.
- Fixed false positive: "JavaScript: …" at the start of a text.
- Livewire 3 and 4: the component snapshot, signed by the server, is checked (HMAC with `APP_KEY`) and skipped when valid, decoded and inspected value by value otherwise; `updates`, `calls` and `memo.children` are always inspected. Removes the false positives on `livewire/update` (JSON quotes, `PROTO-009` on large components).
- GoTestWAF (level 1): 34% → 62% of attacks blocked (53% → 96% excluding Base64), legitimate requests accepted 97.9% → 100%.

### Quality and performance

- Pest (813 tests), Larastan level 8, Pint; CI on PHP 8.2 to 8.5 with Laravel 12 and 13.
- Benchmark (`benchmarks/run.php`): p95 overhead of 0.37 to 0.45 ms on a 20-field form depending on the store.
- Laravel Sail development environment (PHP 8.4, Redis) and workbench with demo data.
- Code, documentation, admin interface and CLI in English.
