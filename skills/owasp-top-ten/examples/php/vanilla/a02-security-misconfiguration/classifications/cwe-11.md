# A02:2025 Security Misconfiguration: CWE-11 ASP.NET Misconfiguration: Creating Debug Binary

Reference: [CWE-11](../../../../../references/a02-security-misconfiguration/classifications/cwe-11.md)

## Vulnerable

```ini
; /usr/local/etc/php/conf.d/99-debug.ini
zend.assertions=1
xdebug.mode=debug,develop
xdebug.start_with_request=yes
xdebug.client_host=0.0.0.0
xdebug.client_port=9003
xdebug.discover_client_host=1
```

```dockerfile
FROM php:8.3-fpm
RUN pecl install xdebug && docker-php-ext-enable xdebug
COPY . /var/www/html
```

The FPM image is a debug build of PHP. The xdebug extension is loaded, assertions stay compiled in, and every request opens an outbound debug connection while `discover_client_host` accepts the caller address. A request that carries `XDEBUG_SESSION=1` or any `X-Forwarded-For` value can make the worker connect to an attacker host and send stack frames, local variables, and the configured mail and database settings.

## Fixed

```ini
; /usr/local/etc/php/conf.d/99-production.ini
zend.assertions=-1
opcache.enable=1
opcache.validate_timestamps=0
display_errors=0
expose_php=0
```

```dockerfile
FROM php:8.3-fpm
ARG PECL_EXTENSIONS=""
RUN if [ -n "$PECL_EXTENSIONS" ]; then pecl install $PECL_EXTENSIONS \
      && docker-php-ext-enable $PECL_EXTENSIONS; fi
COPY . /var/www/html
```

## Why it is fixed

The runtime image installs no debug extension, so no `xdebug.*` setting has any effect and no request can open a debug connection. `zend.assertions=-1` removes the assertion bytecode, so a development assertion cannot print a value in production. OPcache is enabled with timestamp validation off, which also matches an immutable image, and `display_errors` and `expose_php` are off so nothing about the build appears in a response or header.

## Test idea

Run `php -m | grep -c xdebug` inside the container and expect 0, and `php -i | grep zend.assertions` to report -1. Send `GET /index.php?XDEBUG_SESSION=1` with `X-Forwarded-For: 203.0.113.9` and expect 200 with no outbound connection attempt on port 9003 and no `X-Powered-By` header. Force a failed `assert()` path and expect no output in the response body.
