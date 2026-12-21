# WAF Comparison Project benchmark

The [WAF Comparison Project](https://github.com/openappsec/waf-comparison-project) (open-appsec) publishes about one million requests recorded while browsing real websites, and 73,924 attacks. Its main value is the legitimate traffic: GoTestWAF only has 141 legitimate requests, too few to measure false positives.

## Running the benchmark

```bash
php benchmarks/wcp.php --download    # first time: 1.2 GB into build/wcp/ (git-ignored)
php benchmarks/wcp.php               # paranoia level 1, under a minute on a recent machine
php benchmarks/wcp.php --paranoia=2 --workers=4 --samples=50
```

Requires the `zip` and `pcntl` extensions. The archives are read as streams, without being extracted (7.3 GB).

The original tool sends each request to a web server. This script rebuilds the request as PHP would receive it and inspects it in the same process, with auto-ban, flood protection and logs out of the way. On a sample of 6,500 requests also sent over HTTP to a real server, both methods blocked the same number of requests (2,296 attacks and 34 legitimate requests).

The report (`build/wcp/report-pl<N>.json`) lists the mistakes, rule by rule. **It contains recorded traffic, cookies included: do not publish it.**

## Results (December 21, 2026, paranoia level 1)

| | Before | After |
|---|---|---|
| Attacks blocked | 74.84% (55,324) | **92.09%** (68,076 of 73,924) |
| Legitimate requests accepted | 98.78% | **99.17%** (1,031,622 of 1,040,242) |
| Balanced accuracy | 86.81% | **95.63%** |

"Before" is Parry 0.1.1. **The rules were adjusted with this data set**: the "after" column shows that the defects found are fixed, it does not predict the result on unknown traffic. "Before" is the independent measurement. GoTestWAF gives the same figures before and after.

| Attacks | Before | After |
|---|---|---|
| Command execution | 72.12% | 96.60% |
| Log4Shell | 93.64% | 93.64% |
| Shellshock | 83.33% | 95.83% |
| SQL injection | 73.36% | 87.12% |
| Path traversal | 38.88% | 81.32% |
| XSS | 99.19% | 99.19% |
| XXE | 97.14% | 97.14% |

### Legitimate requests that are blocked

272,222 requests are static files, accepted without inspection. Among the 768,020 inspected requests:

| Cause | Before | After |
|---|---|---|
| Addresses foreign to Laravel (`PROBE`): `/wp-admin/`, `.jsp`, `/cgi-bin/`… | 5,461 | 4,594 |
| Request too large or not fully inspected only (`PROTO-002`, `003`, `009`) | 3,551 | 2,175 |
| Everything else | 3,703 (0.48%) | 1,851 (0.24%) |

The first line is intended: these recordings come from WordPress, Magento or Java sites, where such addresses are legitimate. On a Laravel application they are probes.

## What the benchmark revealed

- **`PROTO-009` could block on its own**: three long values in one request (3 × 2 points) reached the threshold. It is now scored once per request.
- **GraphQL**: `@include(if: …)`, `$type: String!` and a `location:` field were taken for PHP, MongoDB and an HTTP header.
- **`javascript:void(0)` and `javascript:;`**, which audience measurement tools copy into cookies and parameters, were taken for XSS.
- `/hudson-bay…` was taken for the Hudson console, `&id&` for the `id` command.
- **File names and tokens** made only of letters, digits, `.`, `-` and `_` were skipped before any rule.

## What remains, and why

- **Encrypted bodies of anti-bot services**: random characters end up looking like a short signature (`$(`, `(&(`, `<? `). Exclude the address if your application receives such bodies.
- **More than 500 parameters** (`PROTO-003`): mostly browsing statistics sent in bulk. Raise `protocol.max_parameters` if you receive large JSON documents.
- **`JWT-001`**: two sites really send unsigned tokens.
- **Path traversal**: the remaining attacks use encodings that PHP never decodes (`0x2f` written as text) or target `/etc/issue`, whose name is an ordinary word.
- **SQL injection**: DB2 and Access syntax, conditions without a quote or a keyword, harmless with bound parameters.

## Data license

The legitimate data set is under the Apache 2.0 license; the attacks come from the [mgm security partners collection](https://github.com/openappsec/mgm-web-attack-payloads). Neither is redistributed with Parry.
