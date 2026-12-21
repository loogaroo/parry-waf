# Installing Parry in a Laravel project

Step-by-step guide to add Parry to a Laravel 12 or 13 project. It takes about fifteen minutes. For the details of each option, see the [README](README.md).

## Before you start

- PHP 8.2 or later (8.3 or later for Laravel 13).
- Recommended: Redis as the cache store.

## 1. Install the package

```bash
composer require loogaroo/parry-waf
```

## 2. Run the installer

```bash
php artisan parry:install
```

The command publishes `config/parry.php` and checks the cache and the log directory. If it reports a problem (`array` store, log directory not writable), fix it before going on.

## 3. Enable the middleware

In `bootstrap/app.php`, add the `prepend` line inside `withMiddleware`:

```php
->withMiddleware(function (Middleware $middleware): void {
    $middleware->prepend(\Loogaroo\Parry\Http\Middleware\ParryMiddleware::class);
})
```

Parry must come **first** to inspect the request before the rest of the application.

## 4. Configure `.env`

To get started, these lines are enough:

```dotenv
PARRY_MODE=detect                                  # logs without blocking anything
PARRY_CACHE_STORE=redis                            # recommended; otherwise remove the line to use the application cache
PARRY_ALLOWED_HOSTS=example.com,www.example.com    # the site's domains (blocks Host header injection)
```

If the application sits behind a proxy, a load balancer or Cloudflare, declare the trusted proxies in `bootstrap/app.php` (`$middleware->trustProxies(at: [...])`). Otherwise Parry sees the proxy's IP for everyone, and an automatic ban would block every visitor.

## 5. Check

```bash
php artisan parry:status
```

The mode must be `detect` and the middleware `registered (global)`. Then send a fake attack:

```bash
curl "https://your-site.test/?q=1%20union%20select%20password%20from%20users"
```

In `detect` mode the page renders normally, and a `"action":"detected"` line appears in `storage/logs/parry-YYYY-MM-DD.log`.

Finally, audit the application's configuration (debug mode, exposed diagnostic tools, cookies, sensitive files in `public/`):

```bash
php artisan parry:audit --production
```

Fix the lines marked ✗ before going live. The command returns an error code while a blocking issue remains: you can add it to your CI.

## 6. Open the admin

The admin lives at `/parry`. Locally, it is accessible without any further setting. In production, authorize your administrators in `app/Providers/AppServiceProvider.php`:

```php
use Illuminate\Support\Facades\Gate;

public function boot(): void
{
    Gate::define('viewParry', fn ($user) => in_array($user->email, ['admin@example.com'], true));
}
```

If the project has no login page (no `login` route), add `PARRY_ADMIN_MIDDLEWARE=web` to `.env`. Otherwise the admin returns an error.

## 7. Deployment

**Keep Parry's state across deployments.** If the deployment script runs `php artisan cache:clear` or `optimize:clear`, the default cache store is emptied, and Parry's bans and statistics with it. Give Parry a dedicated store on its own Redis database (`PARRY_CACHE_STORE=parry`, see [Keeping the state across deployments](README.md#keeping-the-state-across-deployments)). If the state was lost anyway, rebuild it from the logs:

```bash
php artisan parry:import-logs --force
```

## 8. Switch to blocking

Let it run for one to two weeks in `detect`, watching the admin (*Incidents* page) or `php artisan parry:stats --period=7d`.

If a legitimate request is detected, for example a rich editor field that contains HTML, add an exclusion in `config/parry.php`:

```php
'parameters' => [
    ['paths' => ['admin/posts/*'], 'parameters' => ['content'], 'categories' => ['xss']],
],
```

To find out which rule reacts to a value, use the admin's tester or `php artisan parry:test "the value" --target=body`.

When there are no more false positives:

```dotenv
PARRY_MODE=block
```

## Updating Parry

```bash
composer update loogaroo/parry-waf
```

## Alternative: git submodule

To work on Parry inside a project, install it from a submodule instead of step 1:

```bash
git submodule add <repository-url> packages/parry
```

```json
{
    "repositories": [
        { "type": "path", "url": "packages/parry", "options": { "symlink": true } }
    ],
    "require": {
        "loogaroo/parry-waf": "@dev"
    }
}
```

Then run `composer update loogaroo/parry-waf`. The project records a specific commit of Parry:

- **Clone and deploy**: run `git submodule update --init --recursive` before `composer install` (GitLab CI: `GIT_SUBMODULE_STRATEGY: recursive`). Never commit an access token in `.gitmodules`.
- **Update**: `git submodule update --remote packages/parry`, then `composer update loogaroo/parry-waf`, and commit `packages/parry` and `composer.lock`.
- **Docker**: if the build copies `vendor/` without `packages/`, set `"symlink": false`.

## Disabling or removing Parry

- **Disable** without uninstalling anything: `PARRY_MODE=off`.
- **Remove completely:**
  1. Delete the `prepend` line from `bootstrap/app.php`.
  2. Run `composer remove loogaroo/parry-waf`.
  3. Delete `config/parry.php`.
  4. With a submodule: remove the `repositories` entry from `composer.json`, then run `git rm packages/parry`.

## Troubleshooting

| Symptom | Solution |
|---|---|
| `parry:status`: middleware "not found in the global stack" | Check the `prepend` line from step 3, or set `PARRY_AUTO_REGISTER=true`. |
| 500 error on `/parry` | No `login` route in the project: `PARRY_ADMIN_MIDDLEWARE=web`. |
| 403 on `/parry` in production | Define the `viewParry` Gate (step 6). |
| Every visitor has the same IP in the logs | Configure `trustProxies` (step 4). |
| `composer update` cannot find `loogaroo/parry-waf` | With a submodule, it is empty: `git submodule update --init`. |
| The whole site returns 403 after setting `PARRY_ALLOWED_HOSTS` | A domain is missing from the list (www, subdomain, admin domain): add it, or use `*.example.com`. |
| Too many `PROTO-009` alerts on a long field (article, rich editor) | Exclude that field from the rule: `['parameters' => ['content'], 'rules' => ['PROTO-009']]`. |
| Alerts on `livewire/update` (or `livewire-…/update`) | Update Parry: Livewire snapshots are now verified and skipped. A rich editor bound with `wire:model` is excluded with `components.*.updates.<field>` (see the README, *Livewire*). |
| False positive on a header specific to your infrastructure | Add it to `inspection.header_exclusions` in `config/parry.php`. |
| Statistics and bans are empty after a deployment | `cache:clear` flushed the store: rebuild with `php artisan parry:import-logs`, and give Parry a dedicated store (step 7). |
| "database" store warning | It works, but costs one SQL query per visit: switch to Redis (`PARRY_CACHE_STORE=redis`). |
| The block page is in the wrong language | It follows the application locale (English and French provided): `php artisan vendor:publish --tag=parry-translations` to edit it or add a language. |
