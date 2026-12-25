# A02:2025 Security Misconfiguration

Source: [OWASP Top 10:2025 Security Misconfiguration](https://top10.owasp.org/2025/A02_2025-Security_Misconfiguration/)

Mapped CWEs: [List of Mapped CWEs](https://top10.owasp.org/2025/A02_2025-Security_Misconfiguration/#list-of-mapped-cwes) on this page.

## Overview

Security misconfiguration is an application, service, or cloud resource set up incorrectly from a security perspective. Common forms include missing hardening or wrong permissions, unnecessary features, ports, pages, accounts, or test frameworks enabled, default credentials left unchanged, excessive errors or stack traces exposed, security settings weakened after upgrades, unsafe framework or database defaults, and missing or insecure security headers.

The page's prevention guidance:

- Use a repeatable hardening process and keep environments identical except for distinct credentials.
- Run a minimal platform, remove unused features and samples, and review patches and cloud storage permissions.
- Segregate components and tenants at system and network layers.
- Send security headers to clients and automate configuration verification.
- Intercept excessive error messages in one central configuration.
- Use identity federation or short-lived credentials instead of static keys in code, configuration files, or pipelines.

An attacker can log in to an admin console left with default credentials, list a directory and download application files, or read stack traces that expose component versions.

## What fails

Configuration stays at insecure defaults, is incomplete or inconsistent across environments, enables unused features, or leaks detail through errors. Typical cases: default accounts and passwords, verbose stack traces, open CORS, missing security headers, public storage buckets, exposed debug endpoints, and stale configuration that never gets patched.

## When to apply

- Changing server startup, middleware, environment variables, or deployment files.
- Adding headers, CORS policy, error handling, or debug and profiling routes.
- Touching Docker, compose, infrastructure, cloud storage, or CI configuration.
- Reviewing defaults in a new service or app skeleton.

## Classification

| Rule group | Primary CWE | Secondary CWEs | ASVS | Notes |
|---|---|---|---|---|
| Debug code or development features enabled | [CWE-489](classifications/cwe-489.md) | - | 13.4.2 | Page cites V13. |
| Permissive CORS policy | [CWE-942](classifications/cwe-942.md) | - | 3.4.2 | Page cites V13; CORS allowlist requirement is V3.4.2. |
| Cookie missing HttpOnly flag | [CWE-1004](classifications/cwe-1004.md) | - | 3.3.4 | Page cites V13; cookie requirement is V3.3.4. |
| XML external entity parsing | [CWE-611](classifications/cwe-611.md) | - | 1.5.1 | Page cites V13; parser hardening requirement is V1.5.1. |
| Hardcoded password or secret in configuration | [CWE-260](classifications/cwe-260.md) | - | 13.3.1 | Page cites V13. |

CWE IDs come from [List of Mapped CWEs](https://top10.owasp.org/2025/A02_2025-Security_Misconfiguration/#list-of-mapped-cwes) on the OWASP page. ASVS IDs refer to OWASP ASVS 5.0.0.

Rules under `Category-wide controls` have no mapped CWE in this table. In Audit mode, report them with `CWE not mapped` and `ASVS not mapped` and state why. Never invent a CWE or ASVS ID.

## Principles

- Use an automated, repeatable hardening process. Keep environments identical except for credentials.
- Run a minimal platform. Remove unused features, components, samples, and documentation.
- Secure defaults win over convenient defaults. Do not rely on a later cleanup step.
- Send security headers on every response, including errors.
- Centralize error responses. Keep verbose errors and stack traces out of the client.
- Keep secrets out of config, compose files, environment examples, and code.
- Set `HttpOnly`, `Secure`, and `SameSite` on session cookies.
- Disable external entity resolution in every XML parser.

## Rules

### Debug code or development features enabled

- Register profiling, expvar, and debug handlers only when debug is explicitly enabled, and protect them with admin auth or a private listener.
- Do not ship development defaults into production. Verify the production configuration at startup.
- Verify configuration effectiveness with an automated check, at minimum annually and on every config change.

### Permissive CORS policy

- Never combine a wildcard `Access-Control-Allow-Origin` with `Access-Control-Allow-Credentials`.
- Validate any reflected `Origin` against a fixed allowlist and send `Vary: Origin`.

### Cookie missing HttpOnly flag

- Set `HttpOnly`, `Secure`, and `SameSite` on session cookies.
- Use the `__Host-` prefix where the cookie is not shared.

### XML external entity parsing

- Disable DTDs and external entity resolution in every XML parser.
- Reject XML input that declares entities.

### Hardcoded password or secret in configuration

- Use identity federation or short-lived credentials instead of embedded static keys.
- Reject default or empty credentials at startup.
- Keep real passwords and secrets out of config, compose, env examples, and code.

### Category-wide controls

- Keep configs identical across environments except for credentials, which must be distinct.
- Review and patch configuration as part of maintenance, including cloud storage permissions.
- Segregate tiers and components at system and network layers.
- Send security headers to every client: HSTS where HTTPS is served, `X-Content-Type-Options: nosniff`, `X-Frame-Options` or CSP `frame-ancestors`, and a Content-Security-Policy where the app serves HTML.
- Centralize error responses so verbose errors never reach clients. Log the detail server-side.
- Set explicit read header, read, write, and idle timeouts on the server.
- Serve static files from a dedicated directory with directory listing disabled. Do not mount a repository root or filesystem root on the public handler.

## During coding checklist

- [ ] Is every environment value read from config, with no debug or test mode hardcoded?
- [ ] Are default credentials absent from code, compose, and examples?
- [ ] Does middleware set the required security headers?
- [ ] Do error paths return a generic body?
- [ ] Are profiling and admin routes disabled or protected outside development?
- [ ] Is storage private unless the resource is meant to be public?

## Language notes

### Go

- Set `ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout`, and `IdleTimeout` on `http.Server`.
- Use `http.SetCookie` with `HttpOnly`, `Secure`, and `SameSite`. Use the `__Host-` prefix where applicable.
- Serve static files from a dedicated directory with `http.FileServer` and `http.Dir`. Never mount `.` or a repository root.
- Disable DTDs and external entities with `encoding/xml` and reject entity declarations.
- Register `net/http/pprof` and `expvar` only when debug is enabled and behind admin auth or a private listener.

### Python

- Read configuration from the environment. Keep Flask `debug` off outside development.
- Set security headers in `after_request` or in the reverse proxy, and include them on error responses.
- Set `httponly`, `secure`, and `samesite` on session cookies.
- Use a hardened XML parser such as `defusedxml`, or disable entity resolution explicitly.
- Do not expose the Flask debugger or profiler outside development.

### PHP

- Set `display_errors=Off`, `expose_php=Off`, and `APP_DEBUG=false` outside development.
- Send security headers with `header()` in a shared bootstrap or middleware.
- Use `setcookie` or `session_set_cookie_params` with `httponly`, `secure`, and `samesite`.
- Pass `LIBXML_NONET` and avoid loading external entities. Do not use `phpinfo()` in production.
- Laravel uses `config/app.php` and middleware. Symfony keeps the profiler in the dev environment only.

### JavaScript

- Read debug flags, CORS origins, and security headers from environment configuration in Node.js and Next.js; never echo arbitrary origins.
- Do not expose secrets or debug switches through `VITE_` or `NEXT_PUBLIC_` variables; those values are bundled into the browser.
- Set `Content-Security-Policy`, `X-Content-Type-Options`, and cookie `Secure`, `HttpOnly`, and `SameSite` flags in the server response.
- Keep verbose debug logging and development error detail out of production builds.

## Go example

[A02 Go example](../../examples/go/a02-security-misconfiguration/a02-security-misconfiguration.md): a server with debug enabled, wildcard CORS, and raw errors, paired with env-driven config, security headers, and a generic error response.

## Python example

[A02 Python example](../../examples/python/a02-security-misconfiguration/a02-security-misconfiguration.md): a Flask app with debug on, wildcard CORS with credentials, and raw errors, paired with env-driven config, security headers, and a generic error handler.

## PHP examples

- [A02 Vanilla PHP example](../../examples/php/vanilla/a02-security-misconfiguration/a02-security-misconfiguration.md): a bootstrap with debug on, wildcard CORS with credentials, and raw errors, paired with env-driven config, security headers, and a generic error handler.
- [A02 Laravel example](../../examples/php/laravel/a02-security-misconfiguration/a02-security-misconfiguration.md): a Laravel app with debug on, wildcard CORS with credentials, and raw errors, paired with env-driven config, security headers, and a generic error handler.
- [A02 Symfony example](../../examples/php/symfony/a02-security-misconfiguration/a02-security-misconfiguration.md): a Symfony app with profiler on, wildcard CORS with credentials, and raw errors, paired with env-driven config, security headers, and a generic error handler.

## JavaScript examples

- [A02 Node.js example](../../examples/javascript/node/a02-security-misconfiguration/a02-security-misconfiguration.md): debug mode, wildcard CORS, and raw errors, paired with env config, allowlisted CORS, and security headers.
- [A02 Next.js example](../../examples/javascript/nextjs/a02-security-misconfiguration/a02-security-misconfiguration.md): a debug flag, wildcard CORS, and leaked stack traces in Next.js, paired with env-driven config and headers.
- [A02 React example](../../examples/javascript/react/a02-security-misconfiguration/a02-security-misconfiguration.md): a bundled `VITE_` secret and debug flag, paired with public-only config and production-safe defaults.

## Audit checklist

### Debug code or development features enabled

- [ ] Does any environment set debug mode, verbose errors, or stack traces on?
- [ ] Are profiling, metrics, or admin endpoints reachable without protection?
- [ ] Are profiling, expvar, and debug handlers registered only when debug is on and behind admin auth or a private listener?

### Permissive CORS policy

- [ ] Is CORS a wildcard, or does it reflect arbitrary origins?
- [ ] Does CORS refuse a wildcard with credentials and validate reflected origins against a fixed allowlist?

### Cookie missing HttpOnly flag

- [ ] Do session cookies set `HttpOnly`, `Secure`, and `SameSite`, with the `__Host-` prefix where applicable?

### XML external entity parsing

- [ ] Do XML parsers disable DTDs and external entity resolution?

### Hardcoded password or secret in configuration

- [ ] Are default passwords or static credentials present in compose, env examples, or code?
- [ ] Does startup reject default or empty credentials?

### Category-wide controls

- [ ] Are security headers missing on responses?
- [ ] Are static files served from a dedicated directory with directory listing disabled and no repository root mounted?
- [ ] Are Docker images and CI actions pinned instead of `latest` or a moving branch?
- [ ] Does the server set read header, read, write, and idle timeouts?

## Grep hints

| Language | Patterns |
|---|---|
| Go | `DEBUG`, `Debug`, `pprof`, `/debug/pprof/`, `expvar`, `net/http/pprof`, `AllowOrigins`, `Access-Control-Allow-Origin`, `Vary`, `http.FileServer`, `ReadHeaderTimeout`, `http.SetCookie`, `encoding/xml` |
| Python | `app.run(debug=True)`, `DEBUG`, `after_request`, `Access-Control-Allow-Origin`, `set_cookie`, `httponly`, `samesite`, `defusedxml`, `xml.etree` |
| PHP | `display_errors`, `APP_DEBUG`, `phpinfo`, `header(`, `setcookie`, `session_set_cookie_params`, `Access-Control-Allow-Origin`, `LIBXML_NONET`, `libxml_disable_entity_loader` |

## Common mistakes

- Assuming development defaults are removed before production.
- Writing custom error pages for normal handlers but returning raw errors in recovery middleware.
- Setting CORS to reflect the request `Origin` header.
- Keeping `.env.example` values that are real credentials.
- Leaving static access keys in config when the platform supports a workload identity.
- Adding security headers on one route group instead of a shared middleware.

## CWE coverage

Source: [List of Mapped CWEs](https://top10.owasp.org/2025/A02_2025-Security_Misconfiguration/#list-of-mapped-cwes), fetched 2026-12-22. 16 CWEs.

| CWE | Title | Status | Rule group | ASVS | File |
|---|---|---|---|---|---|
| CWE-5 | J2EE Misconfiguration: Data Transmission Without Encryption | Coverage only | - | ASVS not mapped | [cwe-5](classifications/cwe-5.md) |
| CWE-11 | ASP.NET Misconfiguration: Creating Debug Binary | Variant | Debug code or development features enabled | 13.4.2 | [cwe-11](classifications/cwe-11.md) |
| CWE-13 | ASP.NET Misconfiguration: Password in Configuration File | Variant | Hardcoded password or secret in configuration | 13.3.1 | [cwe-13](classifications/cwe-13.md) |
| CWE-15 | External Control of System or Configuration Setting | Coverage only | - | ASVS not mapped | [cwe-15](classifications/cwe-15.md) |
| CWE-16 | Configuration | Coverage only | - | ASVS not mapped | [cwe-16](classifications/cwe-16.md) |
| CWE-260 | Password in Configuration File | Rule group | Hardcoded password or secret in configuration | 13.3.1 | [cwe-260](classifications/cwe-260.md) |
| CWE-315 | Cleartext Storage of Sensitive Information in a Cookie | Coverage only | - | ASVS not mapped | [cwe-315](classifications/cwe-315.md) |
| CWE-489 | Active Debug Code | Rule group | Debug code or development features enabled | 13.4.2 | [cwe-489](classifications/cwe-489.md) |
| CWE-526 | Exposure of Sensitive Information Through Environmental Variables | Coverage only | - | ASVS not mapped | [cwe-526](classifications/cwe-526.md) |
| CWE-547 | Use of Hard-coded, Security-relevant Constants | Coverage only | - | ASVS not mapped | [cwe-547](classifications/cwe-547.md) |
| CWE-611 | Improper Restriction of XML External Entity Reference | Rule group | XML external entity parsing | 1.5.1 | [cwe-611](classifications/cwe-611.md) |
| CWE-614 | Sensitive Cookie in HTTPS Session Without 'Secure' Attribute | Variant | Cookie missing HttpOnly flag | 3.3.4 | [cwe-614](classifications/cwe-614.md) |
| CWE-776 | Improper Restriction of Recursive Entity References in DTDs ('XML Entity Expansion') | Variant | XML external entity parsing | 1.5.1 | [cwe-776](classifications/cwe-776.md) |
| CWE-942 | Permissive Cross-domain Policy with Untrusted Domains | Rule group | Permissive CORS policy | 3.4.2 | [cwe-942](classifications/cwe-942.md) |
| CWE-1004 | Sensitive Cookie Without 'HttpOnly' Flag | Rule group | Cookie missing HttpOnly flag | 3.3.4 | [cwe-1004](classifications/cwe-1004.md) |
| CWE-1174 | ASP.NET Misconfiguration: Improper Model Validation | Coverage only | - | ASVS not mapped | [cwe-1174](classifications/cwe-1174.md) |
