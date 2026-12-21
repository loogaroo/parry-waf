# GoTestWAF benchmark

[GoTestWAF](https://github.com/wallarm/gotestwaf) (Wallarm) sends a few hundred attacks and legitimate requests, then measures what a WAF blocks. It is a measurement independent from Parry's test corpus, which was written alongside the rules.

## Running the benchmark

Sail must be running (`vendor/bin/sail up -d`):

```bash
benchmarks/gotestwaf.sh            # paranoia level 1
benchmarks/gotestwaf.sh 2          # level 2
benchmarks/gotestwaf.sh 1 --testSet=owasp   # extra GoTestWAF options
```

The script:

1. starts a dedicated workbench instance on port 8081 of the container, in `block` mode, with `PARRY_BENCH=1`: auto-ban, flood protection, abuse detection and statistics are disabled so that only the rules are measured (otherwise the tool would be banned after a few attacks and all its following requests, legitimate ones included, would be blocked);
2. runs the `wallarm/gotestwaf` image on the Sail Docker network, against `http://laravel.test:8081/bench/` (a route that answers 200 to everything);
3. writes the JSON and HTML reports to `build/gotestwaf/pl<N>/`.

An attack counts as "blocked" when Parry answers 403; a request that is detected but stays below the block threshold counts as passed. The detection log is in `vendor/orchestra/testbench-core/laravel/storage/logs/gotestwaf.log`. A full run takes about ten seconds.

## Results (GoTestWAF 0.5.8, December 1, 2026, paranoia level 1)

| | Before | After |
|---|---|---|
| Attacks blocked (raw GoTestWAF score) | 34.0% (229/673) | **62.4%** (420/673) |
| Attacks blocked, excluding Base64-encoded payloads | 53.1% (237/446) | **96.0%** (428/446) |
| Legitimate requests accepted | 97.9% (138/141) | **100%** (141/141) |

Paranoia level 2 gives the same figures. "Before": first rule set; "after": inspection of all headers, new categories (SSTI, SSI, LDAP, NoSQL, JNDI), added variants and a fixed `javascript:` false positive. Each fixed bypass was added to the test corpus (`tests/Fixtures/attacks-extra.php`), and the French legitimate corpus gained realistic header sets (`tests/Fixtures/legitimate-extra.php`).

## What is not blocked, and why

**Base64 (235 requests).** GoTestWAF also sends each payload Base64-encoded (`PHNjcmlwdD4=`). An application only runs it if it decodes that Base64 itself. Like OWASP CRS by default, Parry does not decode Base64 in parameters: doing so on every value that looks like it would multiply false positives. This is a choice, not a gap.

**Payloads split by PHP.** Sent unencoded in a form body, some payloads containing `&` (`cmd=127.0.0.1 && ls /etc`, `&lt;svg…`) are split by PHP while parsing: the application never receives the whole injection. Sent properly encoded (URL, path), they are blocked.

**Still not covered (about fifteen requests):**

- incomplete SQL fragments (`/*!UNiOn*/ /*!SeLEct*/+` with nothing after);
- obfuscations aimed at WAFs that strip tags (`autof<x>ocus o<x>nfocus=…`), harmless as they are;
- VBScript / ASP (`Ev al ("Ex"&"e"&"cute(…`), irrelevant for a PHP application;
- "safe" values (only letters, digits, `.`, `-`, `_`, `@`): not inspected, as an optimization — for example an out-of-band callback address entered as a plain e-mail.

## Measuring again

After each rule change: rerun the benchmark, and check that the French corpus (`tests/Fixtures/legitimate.php` and `legitimate-extra.php`) stays free of false positives — it is what protects the target applications.
