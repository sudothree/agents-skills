# A02:2025 Security Misconfiguration: CWE-11 ASP.NET Misconfiguration: Creating Debug Binary

Reference: [CWE-11](../../../../../references/a02-security-misconfiguration/classifications/cwe-11.md)

## Vulnerable

```php
// public/index.php
use Symfony\Component\ErrorHandler\Debug;
use Symfony\Component\HttpFoundation\Request;

require_once dirname(__DIR__).'/vendor/autoload_runtime.php';

Debug::enable();

return function (array $context) {
    return new Kernel($context['APP_ENV'], (bool) $context['APP_DEBUG']);
};
```

```dockerfile
FROM composer:2 AS vendor
WORKDIR /app
COPY composer.json composer.lock ./
RUN composer install --no-scripts --no-interaction
COPY . .
```

The production front controller keeps `Debug::enable()`, which registers Symfony's debug error handler with verbose pages regardless of `APP_DEBUG`, and the image installs the development dependency set. The shipped artifact therefore renders the exception page with the class names, arguments, and file paths that only a debug build should produce.

## Fixed

```php
// public/index.php
use Symfony\Component\HttpFoundation\Request;

require_once dirname(__DIR__).'/vendor/autoload_runtime.php';

return function (array $context) {
    return new Kernel($context['APP_ENV'], (bool) $context['APP_DEBUG']);
};
```

```dockerfile
FROM composer:2 AS vendor
WORKDIR /app
COPY composer.json composer.lock ./
RUN composer install --no-dev --no-scripts --no-interaction --classmap-authoritative
COPY . .
```

## Why it is fixed

Without `Debug::enable()` the front controller registers no debug error handler, so an uncaught exception reaches the production handler and produces the generic error page plus a logged event. `--no-dev` removes `symfony/debug-bundle` and the other development packages from the image, so no bundle or route from the debug tooling exists in the deployed artifact. `--classmap-authoritative` keeps the autoloader to the production class map.

## Test idea

Request `/boom`, a route that throws, and expect 500 with the generic error page: no exception class name, no `#0 /app/src` frame, and no argument dump in the body. Assert the response carries no `X-Debug-Token` or `X-Debug-Token-Link` header. Run `composer show --direct` in the container and expect no `symfony/debug-bundle` line, and `bin/console debug:router` to list no `_debug` route.
