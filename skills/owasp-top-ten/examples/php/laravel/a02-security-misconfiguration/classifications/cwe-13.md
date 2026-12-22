# A02:2025 Security Misconfiguration: CWE-13 ASP.NET Misconfiguration: Password in Configuration File

Reference: [CWE-13](../../../../../references/a02-security-misconfiguration/classifications/cwe-13.md)

## Vulnerable

```dotenv
# .env, committed to the repository
APP_ENV=production
APP_DEBUG=false
APP_KEY=base64:K7h2Qm9vX1Rz4pLw8dCy3nJb6aE0fGuS
DB_CONNECTION=pgsql
DB_HOST=db
DB_USERNAME=app
DB_PASSWORD=Pr0d-Passw0rd
```

```dockerfile
FROM php:8.3-fpm
COPY . /var/www/html
```

Laravel reads its configuration file `.env` at boot, and here that file is committed and copied into the image by a plain `COPY .`. The production database password is therefore in the repository history and in the image, and it also reaches `bootstrap/cache/config.php` whenever the config is cached.

## Fixed

```dockerfile
# .dockerignore
.env
.env.*
!.env.example
```

```dotenv
# .env.example, committed with empty placeholders
APP_ENV=production
APP_KEY=
DB_PASSWORD=
```

```php
// app/Providers/AppServiceProvider.php
public function boot(): void
{
    if ($this->app->environment('production') && file_exists(base_path('.env'))) {
        throw new RuntimeException('refusing to boot with a .env file in production');
    }
}
```

## Why it is fixed

The `.env` file is no longer committed and the `.dockerignore` entries keep it, and every environment-specific variant of it, out of the build context, so the image carries only `.env.example` with empty values. Production variables arrive from the platform environment or a secret store at run time. The boot guard fails closed when a `.env` file is present in production, which catches an image built from a developer tree or a release archive that included the file.

## Test idea

Run `git check-ignore -q .env` and expect exit code 0, and `grep -rn "Pr0d-Passw0rd" .` to return no match. Build the image and run `docker run --rm image tar -tf /var/www/html/.env` and expect `No such file`. Boot the production image with a `.env` file mounted and expect a non-zero exit with `refusing to boot with a .env file in production`, then boot with `DB_PASSWORD` supplied as an environment variable and expect `GET /health` to return 200.
