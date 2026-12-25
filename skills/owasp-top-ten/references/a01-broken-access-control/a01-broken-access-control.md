# A01:2025 Broken Access Control

Source: [OWASP Top 10:2025 Broken Access Control](https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/)

Mapped CWEs: [List of Mapped CWEs](https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/#list-of-mapped-cwes) on this page.

## Overview

Broken access control happens when authorization is enforced in the wrong place or not at all. A caller can read, change, or delete data outside their own scope, reach privileged functions, or bypass checks by changing a URL, request body, token, hidden field, or API request. The OWASP page names IDOR, CSRF, path traversal, open redirect, SSRF, forced browsing, and CORS misconfiguration among the failures.

The page's prevention guidance:

- Enforce access control in trusted server-side code and deny by default except for public resources.
- Implement one access control mechanism and reuse it, including minimal CORS.
- Enforce record ownership and business limits in the domain model.
- Disable directory listing and keep metadata such as `.git` and backup files out of web roots.
- Log access control failures, alert on repeated failures, and rate limit API and controller access.
- Invalidate server-side session IDs on logout, keep stateless JWTs short-lived, and use refresh tokens with revocation for longer-lived tokens.
- Use declarative access control toolkits and cover authorization in unit and integration tests.

An attacker can force browsing to a privileged URL such as an admin path, or send a direct HTTP request to an endpoint whose access control exists only in the front-end.

## What fails

Access control enforces policy so users cannot act outside their intended permissions. Failures let a caller read, modify, or destroy another user's data, reach privileged functions, or bypass checks by changing a URL, request body, token, or hidden field. The category includes IDOR, CSRF, path traversal, open redirect, SSRF, forced browsing, and CORS misconfiguration.

## When to apply

- Adding or changing a route, handler, middleware, or admin endpoint.
- Reading or writing a record selected by an ID, slug, or other user-supplied key.
- Changing CORS, cookies, JWT handling, session lifetime, or logout.
- Serving files, accepting a URL to fetch, or redirecting to a caller-provided target.
- Auditing authorization coverage and tenant isolation.

## Classification

| Rule group | Primary CWE | Secondary CWEs | ASVS | Notes |
|---|---|---|---|---|
| Record ownership (IDOR) | [CWE-639](classifications/cwe-639.md) | - | 8.2.2 | Page cites V8. |
| Missing function-level authorization | [CWE-862](classifications/cwe-862.md) | - | 8.2.1 | Page cites V8. |
| Path traversal from request input | [CWE-22](classifications/cwe-22.md) | - | 5.3.2 | Page cites V8; nearest requirement is V5 File Handling. |
| Open redirect to a caller-provided target | [CWE-601](classifications/cwe-601.md) | - | 3.7.2 | Page cites V8; nearest requirement is V3 frontend redirect allowlist. |
| Server-side fetch of a caller-provided URL (SSRF) | [CWE-918](classifications/cwe-918.md) | - | 1.3.6 | Page cites V8; nearest requirement is V1 SSRF allowlist. |

CWE IDs come from [List of Mapped CWEs](https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/#list-of-mapped-cwes) on the OWASP page. ASVS IDs refer to OWASP ASVS 5.0.0.

Rules under `Category-wide controls` have no mapped CWE in this table. In Audit mode, report them with `CWE not mapped` and `ASVS not mapped` and state why. Never invent a CWE or ASVS ID.

## Principles

- Deny by default. Only public resources skip the authorization check.
- Enforce access control on the server. Front-end checks are user experience only.
- Authenticated is not authorized. Check record ownership or tenant scope for every object.
- Put the owner or tenant predicate in the query that loads or changes the record.
- Use one shared authorization policy or middleware for every route to the same action.
- Return the same generic not-found or forbidden response for missing and forbidden records.
- Constrain file paths, redirect targets, and outbound URLs with allowlists.
- Log access-control denials and test cross-user and cross-tenant access.

## Rules

### Record ownership (IDOR)

- Enforce record ownership in the query or domain model. A row selected by ID must include the caller, tenant, or explicit grant.
- Scope multi-tenant queries by tenant ID in the same query that loads the record.
- Include the owner or tenant predicate in UPDATE and DELETE statements, not only in SELECT, and check the affected row count.
- Do not trust an owner ID sent in the request body, hidden field, or token claim without server-side verification.

### Missing function-level authorization

- Deny by default. Only public resources skip the check.
- Enforce access control on the server. Front-end checks are user experience only.
- Apply authorization through shared middleware or a route policy so a second route to the same handler cannot skip the check.

### Path traversal from request input

- Resolve any request-derived file path under a fixed root, clean it, reject symlinks, and verify the result stays inside that root.
- Reject absolute paths and values that contain a directory component before joining them to the root.

### Open redirect to a caller-provided target

- Resolve redirect targets against the application origin and check the host and scheme against an allowlist.
- Reject scheme-relative and external targets.

### Server-side fetch of a caller-provided URL (SSRF)

- For server-side fetches of caller-supplied URLs, allowlist schemes and hosts and block private and link-local ranges.
- Do not follow redirects to a new host unless the new host passes the same allowlist.

### Category-wide controls

- Implement the authorization check once and reuse it. A declarative policy or well-established toolkit beats scattered checks.
- Keep CORS narrow: explicit trusted origins and methods, no wildcard with credentials.
- Set `Access-Control-Allow-Origin` from a configured allowlist. Never echo the request `Origin` header without a match.
- Invalidate server-side session IDs on logout. Keep JWT access tokens short-lived; for long-lived tokens use refresh tokens with revocation.
- Log access-control denials and alert on repeated failures. Rate limit sensitive endpoints.
- Write authorization tests at the unit and integration level.
- Disable directory listing and keep metadata such as `.git` and backup files out of web roots.

## During coding checklist

- [ ] Is the route behind authentication and the correct authorization policy?
- [ ] Does the lookup include an owner, tenant, or grant predicate?
- [ ] Are IDs parsed and constrained before use?
- [ ] Do redirects, file paths, and outbound URLs use allowlists?
- [ ] Is a denial logged, and is a negative-path test added?

## Language notes

### Go

- Use `database/sql` placeholders and add `user_id` or `tenant_id` to the `WHERE` clause.
- Check `RowsAffected()` for UPDATE and DELETE, and return a generic 404 when the count is zero.
- Resolve the caller from verified context, not `r.FormValue` or the request body.
- For request-derived paths, use `filepath.Base`, `filepath.Join`, a prefix check, and `os.Lstat` to reject symlinks.

### Python

- Use `psycopg` `%s` placeholders and add the owner or tenant predicate to the query.
- Read the caller from the session or a verified token, not request JSON.
- Return `abort(404)` for missing and forbidden records.
- Use `werkzeug.utils.secure_filename` as a helper, then verify the resolved path stays under a fixed root.

### PHP

- Use PDO prepared statements with `?` placeholders and add the owner or tenant predicate to the query.
- Check `rowCount()` for UPDATE and DELETE.
- Laravel uses `DB` or Eloquent with `where('user_id', $userId)`. Symfony uses DBAL with a bound parameter.
- Use `realpath` and a prefix check for request-derived paths, and reject symlinks.

### JavaScript

- Node.js and Next.js enforce ownership and role checks in route handlers and server actions. Do not rely on React route guards or hidden UI.
- Include the caller or tenant predicate in the same query that loads or changes the record, and return the same generic 404 for missing and forbidden rows.
- Validate React Router `navigate` and server `redirect` targets against an origin allowlist; reject scheme-relative and external URLs.
- Keep session and JWT claims server-verified; never trust role, owner, or tenant ids from client state.

## Go example

[A01 Go example](../../examples/go/a01-broken-access-control/a01-broken-access-control.md): an order lookup by ID that trusts the path parameter, paired with the ownership-scoped query.

## Python example

[A01 Python example](../../examples/python/a01-broken-access-control/a01-broken-access-control.md): a Flask order lookup that trusts `order_id`, paired with an ownership-scoped psycopg query and a denial log.

## PHP examples

- [A01 Vanilla PHP example](../../examples/php/vanilla/a01-broken-access-control/a01-broken-access-control.md): a PDO order lookup that trusts the query ID, paired with an ownership-scoped query and a denial log.
- [A01 Laravel example](../../examples/php/laravel/a01-broken-access-control/a01-broken-access-control.md): a Laravel order lookup that trusts `order_id`, paired with an ownership-scoped query and a denial log.
- [A01 Symfony example](../../examples/php/symfony/a01-broken-access-control/a01-broken-access-control.md): a Symfony controller lookup that trusts `orderId`, paired with an ownership-scoped Doctrine DBAL query and a denial log.

## JavaScript examples

- [A01 Node.js example](../../examples/javascript/node/a01-broken-access-control/a01-broken-access-control.md): an Express order route that trusts the path ID, paired with a caller-scoped query and a denial log.
- [A01 Next.js example](../../examples/javascript/nextjs/a01-broken-access-control/a01-broken-access-control.md): a Next.js route handler that loads an order by ID without ownership, paired with a session-scoped query and generic 404.
- [A01 React example](../../examples/javascript/react/a01-broken-access-control/a01-broken-access-control.md): client route gating and a redirect to a query-string target, paired with an allowlisted redirect and a note that the UI guard is not authorization.

## Audit checklist

### Record ownership (IDOR)

- [ ] Does any query select by ID without an owner or tenant predicate?
- [ ] Do UPDATE and DELETE queries include the owner or tenant predicate, and is the affected row count checked?

### Missing function-level authorization

- [ ] Are any routes missing an authorization check?
- [ ] Does a second route to the same handler bypass the authorization middleware or policy?

### Path traversal from request input

- [ ] Is every file path built from request input cleaned and verified to stay under the fixed root before use?

### Open redirect to a caller-provided target

- [ ] Are redirect targets resolved and checked against an allowlist, with scheme-relative and external hosts rejected?

### Server-side fetch of a caller-provided URL (SSRF)

- [ ] Does any server-side fetch accept a caller-supplied URL without a scheme and host allowlist and a private-range block?

### Category-wide controls

- [ ] Are CORS origins restricted to known clients?
- [ ] Is `Access-Control-Allow-Origin` set from a configured allowlist instead of echoing the request origin?
- [ ] Are session IDs invalidated on logout, and are JWTs validated for expiry and claims?
- [ ] Do tests cover cross-user and cross-tenant access?

## Grep hints

| Language | Patterns |
|---|---|
| Go | `HandleFunc(`, `FormValue(`, `PathValue(`, `SELECT .* WHERE .*id`, `RowsAffected()`, `Access-Control-Allow-Origin`, `http.Redirect`, `filepath.Join`, `jwt.Parse` |
| Python | `request.args.get`, `request.form`, `execute(`, `WHERE`, `abort(404)`, `redirect(`, `send_file(`, `os.path.join`, `session` |
| PHP | `$_GET`, `$_POST`, `PDO::prepare`, `->execute`, `rowCount`, `header('Location`, `readfile(`, `realpath`, `$_SESSION` |

## Common mistakes

- Treating authentication middleware as authorization.
- Loading a row by ID and checking ownership after the response is built.
- Trusting an owner ID sent in the request body.
- Returning different errors for missing and forbidden records, which reveals existence.
- Assuming an unguessable ID protects the record.
- Leaving `Access-Control-Allow-Origin: *` on an authenticated API.

## CWE coverage

Source: [List of Mapped CWEs](https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/#list-of-mapped-cwes), fetched 2026-12-22. 40 CWEs.

| CWE | Title | Status | Rule group | ASVS | File |
|---|---|---|---|---|---|
| CWE-22 | Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal') | Rule group | Path traversal from request input | 5.3.2 | [cwe-22](classifications/cwe-22.md) |
| CWE-23 | Relative Path Traversal | Variant | Path traversal from request input | 5.3.2 | [cwe-23](classifications/cwe-23.md) |
| CWE-36 | Absolute Path Traversal | Variant | Path traversal from request input | 5.3.2 | [cwe-36](classifications/cwe-36.md) |
| CWE-59 | Improper Link Resolution Before File Access ('Link Following') | Variant | Path traversal from request input | 5.3.2 | [cwe-59](classifications/cwe-59.md) |
| CWE-61 | UNIX Symbolic Link (Symlink) Following | Variant | Path traversal from request input | 5.3.2 | [cwe-61](classifications/cwe-61.md) |
| CWE-65 | Windows Hard Link | Variant | Path traversal from request input | 5.3.2 | [cwe-65](classifications/cwe-65.md) |
| CWE-200 | Exposure of Sensitive Information to an Unauthorized Actor | Coverage only | - | ASVS not mapped | [cwe-200](classifications/cwe-200.md) |
| CWE-201 | Exposure of Sensitive Information Through Sent Data | Coverage only | - | ASVS not mapped | [cwe-201](classifications/cwe-201.md) |
| CWE-219 | Storage of File with Sensitive Data Under Web Root | Coverage only | - | ASVS not mapped | [cwe-219](classifications/cwe-219.md) |
| CWE-276 | Incorrect Default Permissions | Coverage only | - | ASVS not mapped | [cwe-276](classifications/cwe-276.md) |
| CWE-281 | Improper Preservation of Permissions | Coverage only | - | ASVS not mapped | [cwe-281](classifications/cwe-281.md) |
| CWE-282 | Improper Ownership Management | Coverage only | - | ASVS not mapped | [cwe-282](classifications/cwe-282.md) |
| CWE-283 | Unverified Ownership | Coverage only | - | ASVS not mapped | [cwe-283](classifications/cwe-283.md) |
| CWE-284 | Improper Access Control | Variant | Missing function-level authorization | 8.2.1 | [cwe-284](classifications/cwe-284.md) |
| CWE-285 | Improper Authorization | Variant | Missing function-level authorization | 8.2.1 | [cwe-285](classifications/cwe-285.md) |
| CWE-352 | Cross-Site Request Forgery (CSRF) | Coverage only | - | ASVS not mapped | [cwe-352](classifications/cwe-352.md) |
| CWE-359 | Exposure of Private Personal Information to an Unauthorized Actor | Coverage only | - | ASVS not mapped | [cwe-359](classifications/cwe-359.md) |
| CWE-377 | Insecure Temporary File | Coverage only | - | ASVS not mapped | [cwe-377](classifications/cwe-377.md) |
| CWE-379 | Creation of Temporary File in Directory with Insecure Permissions | Coverage only | - | ASVS not mapped | [cwe-379](classifications/cwe-379.md) |
| CWE-402 | Transmission of Private Resources into a New Sphere ('Resource Leak') | Coverage only | - | ASVS not mapped | [cwe-402](classifications/cwe-402.md) |
| CWE-424 | Improper Protection of Alternate Path | Coverage only | - | ASVS not mapped | [cwe-424](classifications/cwe-424.md) |
| CWE-425 | Direct Request ('Forced Browsing') | Variant | Missing function-level authorization | 8.2.1 | [cwe-425](classifications/cwe-425.md) |
| CWE-441 | Unintended Proxy or Intermediary ('Confused Deputy') | Coverage only | - | ASVS not mapped | [cwe-441](classifications/cwe-441.md) |
| CWE-497 | Exposure of Sensitive System Information to an Unauthorized Control Sphere | Coverage only | - | ASVS not mapped | [cwe-497](classifications/cwe-497.md) |
| CWE-538 | Insertion of Sensitive Information into Externally-Accessible File or Directory | Coverage only | - | ASVS not mapped | [cwe-538](classifications/cwe-538.md) |
| CWE-540 | Inclusion of Sensitive Information in Source Code | Coverage only | - | ASVS not mapped | [cwe-540](classifications/cwe-540.md) |
| CWE-548 | Exposure of Information Through Directory Listing | Coverage only | - | ASVS not mapped | [cwe-548](classifications/cwe-548.md) |
| CWE-552 | Files or Directories Accessible to External Parties | Coverage only | - | ASVS not mapped | [cwe-552](classifications/cwe-552.md) |
| CWE-566 | Authorization Bypass Through User-Controlled SQL Primary Key | Variant | Record ownership (IDOR) | 8.2.2 | [cwe-566](classifications/cwe-566.md) |
| CWE-601 | URL Redirection to Untrusted Site ('Open Redirect') | Rule group | Open redirect to a caller-provided target | 3.7.2 | [cwe-601](classifications/cwe-601.md) |
| CWE-615 | Inclusion of Sensitive Information in Source Code Comments | Coverage only | - | ASVS not mapped | [cwe-615](classifications/cwe-615.md) |
| CWE-639 | Authorization Bypass Through User-Controlled Key | Rule group | Record ownership (IDOR) | 8.2.2 | [cwe-639](classifications/cwe-639.md) |
| CWE-668 | Exposure of Resource to Wrong Sphere | Coverage only | - | ASVS not mapped | [cwe-668](classifications/cwe-668.md) |
| CWE-732 | Incorrect Permission Assignment for Critical Resource | Coverage only | - | ASVS not mapped | [cwe-732](classifications/cwe-732.md) |
| CWE-749 | Exposed Dangerous Method or Function | Coverage only | - | ASVS not mapped | [cwe-749](classifications/cwe-749.md) |
| CWE-862 | Missing Authorization | Rule group | Missing function-level authorization | 8.2.1 | [cwe-862](classifications/cwe-862.md) |
| CWE-863 | Incorrect Authorization | Variant | Missing function-level authorization | 8.2.1 | [cwe-863](classifications/cwe-863.md) |
| CWE-918 | Server-Side Request Forgery (SSRF) | Rule group | Server-side fetch of a caller-provided URL (SSRF) | 1.3.6 | [cwe-918](classifications/cwe-918.md) |
| CWE-922 | Insecure Storage of Sensitive Information | Coverage only | - | ASVS not mapped | [cwe-922](classifications/cwe-922.md) |
| CWE-1275 | Sensitive Cookie with Improper SameSite Attribute | Coverage only | - | ASVS not mapped | [cwe-1275](classifications/cwe-1275.md) |
