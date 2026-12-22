# A02:2025 Security Misconfiguration: CWE-11 ASP.NET Misconfiguration: Creating Debug Binary

Reference: [CWE-11](../../../../../references/a02-security-misconfiguration/classifications/cwe-11.md)

## Vulnerable

```dockerfile
FROM composer:2 AS vendor
WORKDIR /app
COPY composer.json composer.lock ./
RUN composer install --no-scripts --no-interaction
COPY . .
```

```php
// bootstrap/providers.php
return [
    App\Providers\AppServiceProvider::class,
    Barryvdh\Debugbar\ServiceProvider::class,
    Laravel\Telescope\TelescopeServiceProvider::class,
];
```

The image is built from a debug dependency set. `composer install` without `--no-dev` brings Debugbar and Telescope into the runtime layer, and both providers are registered in every environment, so the shipped artifact carries the query log, the request timeline, and the exception recorder that belong to development.

## Fixed

```dockerfile
FROM composer:2 AS vendor
WORKDIR /app
COPY composer.json composer.lock ./
RUN composer install --no-dev --no-scripts --no-interaction --classmap-authoritative
COPY . .
```

```php
// bootstrap/providers.php
return array_values(array_filter([
    App\Providers\AppServiceProvider::class,
    env('APP_ENV') === 'local' ? Barryvdh\Debugbar\ServiceProvider::class : null,
    env('APP_ENV') === 'local' ? Laravel\Telescope\TelescopeServiceProvider::class : null,
]));
```

## Why it is fixed

`--no-dev` installs only the production dependency set, so the debug packages are absent from the autoloader and their routes cannot be registered. The provider list is filtered by `APP_ENV`, which is `production` in the shipped image, so even a developer machine that has the packages installed does not register them outside local. `--classmap-authoritative` also stops the autoloader from scanning the filesystem for a class that a stale dev package left behind.

## Test idea

Send `GET /_debugbar/open` and `GET /telescope/requests` and expect 404 for both with no JSON payload. Run `composer show --direct` inside the container and expect no `barryvdh/laravel-debugbar` or `laravel/telescope` line, and `php artisan route:list` to list neither `_debugbar` nor `telescope` routes. Trigger an exception and expect a generic 500 page with no query list.
