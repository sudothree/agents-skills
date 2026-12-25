---
name: owasp-top-ten
description: Use when writing, reviewing, or auditing web-facing code such as HTTP handlers, APIs, authorization, authentication, input handling, HTML or template output, browser UI, file upload, file paths, redirects, sessions and cookies, rate limits, crypto, configuration, dependencies, logging, or error handling, including JavaScript, Node.js, Next.js, and React, or when asked for an OWASP Top 10:2025 security audit or review.
---

# OWASP Top 10:2025

Source: [OWASP Top 10:2025](https://top10.owasp.org/2025/)

This skill turns the 2025 Top 10 into coding rules and an audit checklist. The live OWASP pages are the reference. When a line here and a page disagree, the page wins. If the live page is unavailable, follow this file and say the page was not verified.

## Modes

- **During** (default): the user is editing or adding web-facing code. Apply the applicable category rules while you write.
- **Audit**: the user asks for a security audit, review, or assessment. Report findings only. Do not edit code until the user approves specific findings.

Resolve the mode from the request and state it in one line before the work begins.

## Category router

Read the linked category file before editing code that touches a row below, or when the symptom matches. The router names every category so you do not guess an identifier.

| Category | Read when |
|---|---|
| [A01 Broken Access Control](references/a01-broken-access-control/a01-broken-access-control.md) | Routes, handlers, middleware, admin endpoints, object IDs, record ownership, CORS, SSRF, redirects, cookies, JWT claims, session state |
| [A02 Security Misconfiguration](references/a02-security-misconfiguration/a02-security-misconfiguration.md) | Config files, env, debug flags, security headers, CORS defaults, error pages, cloud or storage permissions, default credentials, directory listing |
| [A03 Software Supply Chain Failures](references/a03-software-supply-chain-failures/a03-software-supply-chain-failures.md) | Dependencies, lockfiles and checksum files, Docker images, CI/CD workflows, build scripts, SBOM, third-party actions, package sources |
| [A04 Cryptographic Failures](references/a04-cryptographic-failures/a04-cryptographic-failures.md) | Password hashing, encryption at rest, TLS settings, tokens, randomness, key handling, secrets, sensitive data storage |
| [A05 Injection](references/a05-injection/a05-injection.md) | SQL or NoSQL queries, OS commands, template or HTML output, LDAP, XPath, dynamic identifiers, log formatting with user input |
| [A06 Insecure Design](references/a06-insecure-design/a06-insecure-design.md) | New feature or workflow design, business logic, trust boundaries, rate limits or quotas, threat modeling, tenant isolation |
| [A07 Authentication Failures](references/a07-authentication-failures/a07-authentication-failures.md) | Login, registration, logout, password reset or recovery, MFA, password policy, session issuance, token audience and issuer |
| [A08 Software or Data Integrity Failures](references/a08-software-or-data-integrity-failures/a08-software-or-data-integrity-failures.md) | Deserialization, webhooks, update or artifact verification, CI/CD integrity, unsigned data, replay protection |
| [A09 Security Logging and Alerting Failures](references/a09-security-logging-and-alerting-failures/a09-security-logging-and-alerting-failures.md) | Logging code, audit trails, security events, alerts, log encoding, sensitive data in logs, monitoring hooks |
| [A10 Mishandling of Exceptional Conditions](references/a10-mishandling-of-exceptional-conditions/a10-mishandling-of-exceptional-conditions.md) | Error handling, uncaught exceptions or panics, fail-open defaults, missing parameters, switch defaults, cleanup or rollback, resource limits, request timeouts |

Category references live at `references/{category}/{category}.md`, with CWE classification files at `references/{category}/classifications/cwe-<id>.md`. Category examples live at `examples/<lang>/<category>/<category>.md` (`<lang>` is `go`, `python`, `php/{vanilla,laravel,symfony}`, or `javascript/{node,nextjs,react}`), with classification examples at `examples/<lang>/<category>/classifications/cwe-<id>.md`. The same category slugs are used in both layouts. The principles and rules are language-neutral; the language notes and examples carry the stack-specific APIs.

## Non-negotiables

Apply these in every change, even when no category file was opened.

- Authorize on the server with deny-by-default. Authentication alone does not prove ownership of a record.
- Scope object queries to the caller (owner, tenant, or explicit grant), and return a generic not-found or forbidden response.
- Use parameterized queries and safe command APIs. Never build SQL, shell, or HTML from user input by concatenation.
- Keep secrets out of code and logs. Read them from the environment or a secret store.
- Fail closed on errors and unknown values. Roll back partial work and clean up resources.
- Return a generic error to the client with a correlation ID; log the detail server-side without credentials.
- Validate input at every trust boundary, including internal endpoints.
- Take dependencies from trusted sources, pinned and checksummed.
- Log security events: login outcomes, access-control denials, and validation failures.
- Add a negative-path test for each security rule you implement.

## During mode

1. Classify the change with the router and read each applicable category file before editing.
2. Detect the stack from the project manifest: `go.mod`, `requirements.txt` or `pyproject.toml`, `composer.json` plus `artisan` or `bin/console`, or `package.json` where a `next` dependency means Next.js, `react` without `next` means React, and otherwise Node.js. Apply the non-negotiables, the category `## Principles`, and the matching `## Language notes` and example. Adapt the example to the project's conventions; do not copy a snippet across stacks. If no example matches the stack, use the principles and state that no example was applied.
3. Run the category's `## During coding checklist` and add the negative-path test it requires.
4. At completion, report:

   ```text
   Categories: A01, A09
   Files changed: internal/orders/handler.go, internal/orders/handler_test.go
   Tests: go test ./internal/orders -run TestGetOrderCrossUser
   ```

The `## During coding checklist` is the minimum. The `## Rules` are the full set.

In During mode, use `## Principles`, `## Rules`, `## During coding checklist`, the matching `## Language notes` subsection, the matching example section, and `## Common mistakes`. Skip `## Audit checklist` and `## CWE coverage`; they are Audit mode material.

## Audit mode

1. Define scope: files, routes, or the whole repository.
2. Read each applicable category file and run its audit checklist.
3. Follow [the audit rubric](references/audit-rubric.md). Every confirmed finding needs `file:line`, quoted evidence, a concrete exploit sentence, and a fix. Check the category's `Classification` table first and use it for the CWE and ASVS; use the category's `## CWE coverage` table only when no rule-group row matches the finding. If a category-wide control has no mapped CWE, write `CWE not mapped` and `ASVS not mapped`; never invent one. If a finding maps to a CWE that is only in the category's `## CWE coverage` table, use the coverage row's ASVS or `ASVS not mapped`; never invent an ID. Put design observations and needs-verification questions in their own lists without an ID or severity.
4. Report in chat only, using the rubric's table, followed by the categories checked with no findings. Do not write a report file unless the user asks.
5. Report only what the code shows. If evidence is missing, do not report the finding. Do not edit code until the user selects findings to fix.

## Scope limits

This skill covers web application security awareness while coding and auditing. It does not replace a penetration test or a formal compliance review. Do not state OWASP facts beyond the linked pages, and do not invent CVEs, scores, or statistics.

## Rationalizations

| Excuse | Reality |
|---|---|
| "Middleware handles auth." | Confirm the route is behind it, then check ownership or tenant on each record. Authenticated is not authorized. |
| "It is an internal endpoint." | Internal callers still get authorization, validation, and safe errors. Trust boundaries move, they do not disappear. |
| "We will add logging later." | Add the security log event in the same change. Later does not arrive. |
| "The framework escapes output." | Verify each sink: template vs raw SQL vs shell vs log. One unescaped sink is enough. |
| "It is a small helper." | Small helpers are where fail-open defaults and missing checks live. Check the helper too. |
| "The ID is hard to guess." | Random IDs are not authorization. Scope the query. |

## Red flags

Pause and fix when the code you just wrote has any of these:

- String concatenation, `fmt.Sprintf`, or an f-string inside a SQL query, shell command, or raw HTML.
- `InsecureSkipVerify`, `verify=False`, permissive CORS, or `Debug` enabled.
- A password, token, or key in a log call or URL query.
- An ignored error (`_ =`, empty `if err` branch, `except: pass`) or a raw error message (`err.Error()`, `str(exc)`) returned to the client.
- A hardcoded credential, API key, or connection string with a password.
- A new dependency without a pinned version and updated checksum file.
- An `allow` or `permit` path that defaults to true when a field is unknown or missing.
- A handler that looks up an object by ID without a caller or tenant predicate.
- PHP request input concatenated into SQL, passed to `exec`, `shell_exec`, `system`, or `proc_open` as a shell string, or decoded with `unserialize`.
- `APP_DEBUG=true`, `display_errors=On`, `$e->getMessage()` in the response, `md5` or `sha1` for passwords, `rand` or `mt_rand` for tokens, Twig `|raw` or Blade `{!! !!}` on request data, or `eval`.

## Verification

- Run the project test suite and the negative-path tests added in this change.
- Run `go vet ./...` when Go code changed, or the project's Python linter and type checker when Python code changed.
- Run `php -l` on changed PHP files, and PHPStan or Psalm when the project configures one.
- Run `composer audit` when PHP dependencies changed.
- Confirm no secret, token, or credential was added to code or logs.
