# A03 Symfony Example: Software Supply Chain Failures

## Vulnerable

```dockerfile
FROM php:latest
COPY . /src
WORKDIR /src
RUN composer install
CMD ["php", "-S", "0.0.0.0:8000", "-t", "public"]
```

```json
{
  "require": {
    "symfony/framework-bundle": "*"
  }
}
```

```yaml
# .github/workflows/ci.yml
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@main
      - uses: shivammathur/setup-php@v2
      - run: composer install
      - run: php bin/phpunit
```

## Fixed

```dockerfile
FROM composer:2.7.7@sha256:<digest> AS vendor
WORKDIR /src
COPY composer.json composer.lock ./
RUN composer install --no-dev --no-scripts --prefer-dist --no-interaction --no-progress
COPY . .

FROM php:8.3-fpm-bookworm@sha256:<digest>
WORKDIR /app
COPY --from=vendor /src /app
RUN useradd --create-home --uid 10001 appuser
USER appuser
CMD ["php", "-S", "0.0.0.0:8000", "-t", "public"]
```

```json
{
  "require": {
    "symfony/framework-bundle": "<pinned-version>"
  }
}
```

```yaml
# .github/workflows/ci.yml
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
      - uses: shivammathur/setup-php@<commit-sha> # pin to a reviewed commit
        with:
          php-version: '8.3'
          coverage: none
      - run: composer validate --strict
      - run: composer install --prefer-dist --no-interaction --no-progress
      - run: composer audit --locked
      - run: php bin/phpunit
```

## Why it is fixed

Base images and CI actions are pinned to immutable digests or commit SHAs, so a replaced tag or moved branch cannot change what runs. The committed `composer.lock` and exact constraints make installs reproducible. `composer validate --strict` checks the manifest, and `composer audit --locked` fails on known vulnerable packages. The workflow token is read-only, and the runtime image runs as a non-root user.

## Test idea

Corrupt `composer.lock` or point an image at a nonexistent digest and run the pipeline. Expect failure before deploy. Add a dependency with a known advisory and expect `composer audit --locked` to fail the job.
