# PHP Examples Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add PHP examples for A01 through A10 across three stacks (vanilla PHP, Laravel 11, and Symfony 7) under `examples/php/` and wire them into `SKILL.md`, the category references, and `README.md`.

**Architecture:** Each stack gets ten Markdown files under `examples/php/{vanilla,laravel,symfony}/`, following the Go and Python example shape (`Vulnerable`, `Fixed`, `Why it is fixed`, `Test idea`). Every category reference gets one `## PHP examples` section linking the three stack variants. `SKILL.md` names the three stacks, and `README.md` adds the stack layout lines and a `PHP examples` table column.

**Tech Stack:** PHP 8.3, vanilla PHP with PDO/PostgreSQL and Monolog, Laravel 11 with DB/Eloquent and Monolog, Symfony 7 with Doctrine DBAL, Security, Twig, Process, Composer, and Monolog. All stacks use `password_hash` with Argon2id and libsodium for AEAD.

**Spec:** `AGENTS.md`, `SKILL.md`, `references/`, and the existing `examples/go/` and `examples/python/` sets define the required shape, rules, and verification.

## Global Constraints

- Mirror the existing example headings exactly: title, `## Vulnerable`, `## Fixed`, `## Why it is fixed`, `## Test idea`.
- Keep each example to one vulnerable pattern and one fixed pattern that maps to the existing category rules.
- Use the existing category filenames and reference descriptions as anchors. Do not invent OWASP facts, CVEs, scores, or statistics.
- Write new prose without em dashes. Use commas, periods, colons, or parentheses.
- Update `SKILL.md`, each affected `references/<category>.md`, and `README.md` in the same change.
- Keep comments only where they explain intent or a constraint, following the existing vulnerable/fixed pattern.
- Each stack uses its own idioms: vanilla PHP uses request globals, `header`, `http_response_code`, `setcookie`, and PDO; Laravel uses routes, `DB`, `Log`, `RateLimiter`, `Process`, Blade, and session helpers; Symfony uses controllers, HttpFoundation, Doctrine DBAL, Twig, Process, RateLimiterFactory, Security, and `LoggerInterface`.
- Do not commit or push until the user asks.
- PHP CLI is not installed in this workspace; verify syntax by inspection and run the structure and link checks instead of `php -l`.

## Review Focus

- Relative links from `README.md`, `SKILL.md`, and each `references/` file resolve to `examples/php/{vanilla,laravel,symfony}/` files.
- Every fixed example enforces the category rule: ownership predicate, hardened defaults, pinned supply chain, AEAD with random nonce, safe query/command/template APIs, server-derived business state, session rotation, raw-body HMAC with replay window, structured security events, and checked rollback.
- Test ideas name a concrete negative input and the expected status, log event, state change, or timing behavior.
- `SKILL.md` keeps `name: owasp-top-ten` and routes to all three PHP stacks; `README.md` lists Go, Python, vanilla PHP, Laravel, and Symfony in sync.
- No example contradicts another category file or treats a framework default as an explicit control.

---

### Task 1: A01 Broken Access Control PHP examples

**Files:**
- Create: `examples/php/vanilla/a01-broken-access-control.md`
- Create: `examples/php/laravel/a01-broken-access-control.md`
- Create: `examples/php/symfony/a01-broken-access-control.md`
- Modify: `references/a01-broken-access-control.md`

**Interfaces:**
- Consumes: the existing `references/a01-broken-access-control.md` rule set and Go/Python example layout.
- Produces: three PHP stack examples and a `## PHP examples` reference section linking all three.

- [ ] **Step 1: Write the three PHP examples**

Vanilla: a PHP script reads `(int) $_GET['id']` and runs a PDO query by id only; the fixed version reads the caller from `$_SESSION['user_id']`, validates the integer id, scopes `WHERE id = ? AND user_id = ?`, returns a generic 404, and logs a Monolog warning with `order_id` and `user_id`.

Laravel: a route `GET /orders/{orderId}` runs `DB::selectOne('SELECT id, user_id, total_cents FROM orders WHERE id = ?', [$orderId])`; the fixed version uses `$request->user()->id` with `WHERE id = ? AND user_id = ?`, returns the same 404, and logs through `Log::warning`.

Symfony: a controller action accepts `int $orderId` and `Connection $db` and calls `fetchAssociative` by id; the fixed version uses `$this->getUser()->getId()` and DBAL `fetchAssociative` with `WHERE id = ? AND user_id = ?`, returns the same 404, and logs through `LoggerInterface::warning`.

Each file keeps the four required headings and a test idea that requests an order owned by another user, expects 404 with no body and one warning log, then requests as the owner and expects 200.

- [ ] **Step 2: Add the PHP reference section**

Add this section after the Python example in `references/a01-broken-access-control.md`:

```markdown
## PHP examples

- [A01 Vanilla PHP example](../examples/php/vanilla/a01-broken-access-control.md): a PDO order lookup that trusts the query ID, paired with an ownership-scoped query and a denial log.
- [A01 Laravel example](../examples/php/laravel/a01-broken-access-control.md): a Laravel order lookup that trusts `order_id`, paired with an ownership-scoped query and a denial log.
- [A01 Symfony example](../examples/php/symfony/a01-broken-access-control.md): a Symfony controller lookup that trusts `orderId`, paired with an ownership-scoped Doctrine DBAL query and a denial log.
```

- [ ] **Step 3: Verify the task output**

Run: `test -f examples/php/vanilla/a01-broken-access-control.md && test -f examples/php/laravel/a01-broken-access-control.md && test -f examples/php/symfony/a01-broken-access-control.md && grep -c "php/.*a01-broken-access-control.md" references/a01-broken-access-control.md`
Expected: files exist and grep returns 3.

---

### Task 2: A02 Security Misconfiguration PHP examples

**Files:**
- Create: `examples/php/vanilla/a02-security-misconfiguration.md`
- Create: `examples/php/laravel/a02-security-misconfiguration.md`
- Create: `examples/php/symfony/a02-security-misconfiguration.md`
- Modify: `references/a02-security-misconfiguration.md`

**Interfaces:**
- Consumes: the existing `references/a02-security-misconfiguration.md` rules.
- Produces: three PHP stack examples and a `## PHP examples` reference section.

- [ ] **Step 1: Write the three PHP examples**

Vanilla: the vulnerable bootstrap sets `display_errors` on, sends wildcard CORS with credentials, exposes a debug config route, and prints exception messages and traces; the fixed bootstrap reads config from the environment, sends the security headers, reflects only allowlisted CORS origins, gates debug behind config plus an admin session, and returns a generic error with a request ID while logging detail.

Laravel: the vulnerable app sets `'debug' => true`, wildcard CORS with credentials, exposes `/debug/config`, and renders exception messages and traces; the fixed app reads debug and origins from environment configuration, adds a `SecurityHeaders` middleware, gates the debug route behind debug mode plus admin, and logs exception detail behind a generic JSON body with a request ID.

Symfony: the vulnerable config enables the profiler, uses wildcard CORS with credentials, exposes a debug route, and returns traces from an exception listener; the fixed config reads debug and origins from the environment, adds a response event subscriber with the security headers, gates the debug route behind `%kernel.debug%` plus `ROLE_ADMIN`, and logs detail behind a generic response with a request ID.

Each test idea checks headers on a failing route and a control route, asserts the failing body contains no stack trace or path, and asserts an unknown origin receives no `Access-Control-Allow-Origin` echo.

- [ ] **Step 2: Add the PHP reference section**

Append after the Python example in `references/a02-security-misconfiguration.md` a `## PHP examples` section with three links. Use descriptions matching the A01 pattern: a vulnerable stack setup with debug, wildcard CORS, and raw errors, paired with env-driven config, security headers, and a generic error handler.

- [ ] **Step 3: Verify the task output**

Run: `test -f examples/php/vanilla/a02-security-misconfiguration.md && test -f examples/php/laravel/a02-security-misconfiguration.md && test -f examples/php/symfony/a02-security-misconfiguration.md && grep -c "php/.*a02-security-misconfiguration.md" references/a02-security-misconfiguration.md`
Expected: files exist and grep returns 3.

---

### Task 3: A03 Software Supply Chain Failures PHP examples

**Files:**
- Create: `examples/php/vanilla/a03-software-supply-chain-failures.md`
- Create: `examples/php/laravel/a03-software-supply-chain-failures.md`
- Create: `examples/php/symfony/a03-software-supply-chain-failures.md`
- Modify: `references/a03-software-supply-chain-failures.md`

**Interfaces:**
- Consumes: the existing `references/a03-software-supply-chain-failures.md` rules.
- Produces: three PHP stack examples and a `## PHP examples` reference section.

- [ ] **Step 1: Write the three PHP examples**

All three show a vulnerable `FROM php:latest` image, an unlocked `composer install`, a floating Composer constraint (`monolog/monolog`, `laravel/framework`, or `symfony/framework-bundle` with `*`), and CI using `actions/checkout@main` and an unpinned setup action.

The fixed versions show digest-pinned `composer:2.7.7@sha256:<digest>` and `php:8.3-fpm-bookworm@sha256:<digest>` stages, a committed `composer.lock`, `composer install --no-dev --no-scripts --prefer-dist --no-interaction --no-progress`, a non-root runtime user, a read-only workflow token, actions pinned to commit SHAs, `composer validate --strict`, `composer audit --locked`, and tests.

Each test idea corrupts `composer.lock` or points an image at a nonexistent digest and expects failure before deploy, then adds a dependency with a known advisory and expects `composer audit` to fail the job.

- [ ] **Step 2: Add the PHP reference section**

Append after the Python example in `references/a03-software-supply-chain-failures.md` a `## PHP examples` section with three links. Use descriptions matching the A01 pattern: floating image, unlocked Composer install, and unpinned CI action, paired with digest-pinned images, `composer.lock` installs, `composer audit`, and a non-root runtime.

- [ ] **Step 3: Verify the task output**

Run: `test -f examples/php/vanilla/a03-software-supply-chain-failures.md && test -f examples/php/laravel/a03-software-supply-chain-failures.md && test -f examples/php/symfony/a03-software-supply-chain-failures.md && grep -c "php/.*a03-software-supply-chain-failures.md" references/a03-software-supply-chain-failures.md`
Expected: files exist and grep returns 3.

---

### Task 4: A04 Cryptographic Failures PHP examples

**Files:**
- Create: `examples/php/vanilla/a04-cryptographic-failures.md`
- Create: `examples/php/laravel/a04-cryptographic-failures.md`
- Create: `examples/php/symfony/a04-cryptographic-failures.md`
- Modify: `references/a04-cryptographic-failures.md`

**Interfaces:**
- Consumes: the existing `references/a04-cryptographic-failures.md` rules.
- Produces: three PHP stack examples and a `## PHP examples` reference section.

- [ ] **Step 1: Write the three PHP examples**

All three show the vulnerable `hash('sha256', $password)` password hash and `openssl_encrypt` with `aes-256-cbc` and a static IV. The fixed versions use `password_hash($password, PASSWORD_ARGON2ID)` and `password_verify`, plus `sodium_crypto_aead_xchacha20poly1305_ietf_encrypt` with a nonce from `random_bytes` prefixed to the ciphertext and a decrypt path that rejects tampering.

Laravel and Symfony keep the built-in PHP functions in the fixed snippets; the surrounding app wiring is already shown by the other category examples.

Each test idea hashes the same password twice and expects different outputs, encrypts the same plaintext twice and expects different ciphertexts, flips one ciphertext byte and expects decryption failure, and confirms the stored Argon2id parameters meet the current minimum.

- [ ] **Step 2: Add the PHP reference section**

Append after the Python example in `references/a04-cryptographic-failures.md` a `## PHP examples` section with three links. Use descriptions matching the A01 pattern: unsalted SHA-256 and static-IV AES-CBC, paired with Argon2id via `password_hash` and XChaCha20-Poly1305 with a random nonce.

- [ ] **Step 3: Verify the task output**

Run: `test -f examples/php/vanilla/a04-cryptographic-failures.md && test -f examples/php/laravel/a04-cryptographic-failures.md && test -f examples/php/symfony/a04-cryptographic-failures.md && grep -c "php/.*a04-cryptographic-failures.md" references/a04-cryptographic-failures.md`
Expected: files exist and grep returns 3.

---

### Task 5: A05 Injection PHP examples

**Files:**
- Create: `examples/php/vanilla/a05-injection.md`
- Create: `examples/php/laravel/a05-injection.md`
- Create: `examples/php/symfony/a05-injection.md`
- Modify: `references/a05-injection.md`

**Interfaces:**
- Consumes: the existing `references/a05-injection.md` rules.
- Produces: three PHP stack examples and a `## PHP examples` reference section.

- [ ] **Step 1: Write the three PHP examples**

Vanilla: the vulnerable code concatenates into `$pdo->query("SELECT id, name FROM products WHERE name = '" . $q . "'")`, runs `shell_exec('report --filter ' . $q)`, and echoes `$q` raw; the fixed code binds `?` through prepare/execute, runs `proc_open(['report', '--filter', $q], ...)`, and escapes with `htmlspecialchars($q, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')`.

Laravel: the vulnerable code concatenates into `DB::select`, runs `Process::fromShellCommandline('report --filter ' . $q)`, and returns raw HTML; the fixed code binds `?` through `DB::select`, runs `Process::run(['report', '--filter', $q])`, and renders a Blade view where `{{ $item->name }}` escapes the value.

Symfony: the vulnerable code concatenates into Doctrine DBAL `executeQuery`, runs `Process::fromShellCommandline`, and returns a raw `Response`; the fixed code binds `?` through `executeQuery`, runs `new Process(['report', '--filter', $q])`, and renders a Twig template with autoescaping.

Each test idea sends `q = ' OR 1=1 --`, `q = "; touch /tmp/pwned"`, `q = <script>alert(1)</script>`, and `q = {{7*7}}`, asserting no rows or database detail leak, literal argv execution, escaped HTML, and literal template text.

- [ ] **Step 2: Add the PHP reference section**

Append after the Python example in `references/a05-injection.md` a `## PHP examples` section with three links. Use descriptions matching the A01 pattern: concatenated SQL, a shell command string, and raw HTML output, paired with bound parameters, argv execution, and escaped Blade or Twig output.

- [ ] **Step 3: Verify the task output**

Run: `test -f examples/php/vanilla/a05-injection.md && test -f examples/php/laravel/a05-injection.md && test -f examples/php/symfony/a05-injection.md && grep -c "php/.*a05-injection.md" references/a05-injection.md`
Expected: files exist and grep returns 3.

---

### Task 6: A06 Insecure Design PHP examples

**Files:**
- Create: `examples/php/vanilla/a06-insecure-design.md`
- Create: `examples/php/laravel/a06-insecure-design.md`
- Create: `examples/php/symfony/a06-insecure-design.md`
- Modify: `references/a06-insecure-design.md`

**Interfaces:**
- Consumes: the existing `references/a06-insecure-design.md` rules.
- Produces: three PHP stack examples and a `## PHP examples` reference section.

- [ ] **Step 1: Write the three PHP examples**

Vanilla: the vulnerable script trusts `amount_cents` from the JSON body with no ownership, limit, idempotency, or state check; the fixed script reads `$_SESSION['user_id']`, checks a rate limiter, requires `HTTP_IDEMPOTENCY_KEY`, loads the order with `WHERE id = ? AND user_id = ? AND status = 'delivered'`, uses the stored `total_cents`, and calls the payment service with the key.

Laravel: the vulnerable controller trusts `amount_cents` from the request; the fixed controller uses `RateLimiter`, requires `Idempotency-Key`, loads the order scoped to `$request->user()->id` and `delivered` status or returns 409, uses the stored total, and calls `refundOnce` with the key.

Symfony: the vulnerable controller trusts the request payload; the fixed controller uses `RateLimiterFactory`, requires the idempotency header, loads the order scoped to the session user and `delivered` status with DBAL, uses the stored total, and calls `refundOnce` with the key.

Each test idea posts a larger amount and expects the stored total, posts the same idempotency key twice and expects one refund, targets another user's order and expects 404 or 409 with no payment call, and exceeds the limiter to expect 429.

- [ ] **Step 2: Add the PHP reference section**

Append after the Python example in `references/a06-insecure-design.md` a `## PHP examples` section with three links. Use descriptions matching the A01 pattern: a refund endpoint that trusts a client amount and has no limit, paired with a stored order amount, per-user limiter, ownership check, and idempotency key.

- [ ] **Step 3: Verify the task output**

Run: `test -f examples/php/vanilla/a06-insecure-design.md && test -f examples/php/laravel/a06-insecure-design.md && test -f examples/php/symfony/a06-insecure-design.md && grep -c "php/.*a06-insecure-design.md" references/a06-insecure-design.md`
Expected: files exist and grep returns 3.

---

### Task 7: A07 Authentication Failures PHP examples

**Files:**
- Create: `examples/php/vanilla/a07-authentication-failures.md`
- Create: `examples/php/laravel/a07-authentication-failures.md`
- Create: `examples/php/symfony/a07-authentication-failures.md`
- Modify: `references/a07-authentication-failures.md`

**Interfaces:**
- Consumes: the existing `references/a07-authentication-failures.md` rules.
- Produces: three PHP stack examples and a `## PHP examples` reference section.

- [ ] **Step 1: Write the three PHP examples**

Vanilla: the vulnerable login compares SHA-256 hashes with plain equality, returns distinguishable errors, has no limit, and redirects to `/home?session=<user id>`; the fixed login applies a rate limiter per username and IP, returns identical errors, verifies a dummy Argon2id hash for unknown users, uses `password_verify`, calls `session_regenerate_id(true)` with `$_SESSION['user_id']`, sets cookie flags `httponly`, `secure`, and `samesite=Lax`, and logs fixed security events.

Laravel: the vulnerable handler returns distinct errors, compares a SHA-256 hash, has no limiter, and puts a session in the URL; the fixed handler uses `RateLimiter`, uniform errors, dummy Argon2id verification, `password_verify`, `Auth::login`, `$request->session()->regenerate()`, session cookie config flags, and structured `Log` events.

Symfony: the vulnerable handler has the same issues; the fixed handler uses `RateLimiterFactory`, uniform errors, dummy verification, the Symfony password hasher or `password_verify`, `$request->getSession()->migrate(true)`, session cookie config flags (`cookie_httponly`, `cookie_secure`, `cookie_samesite`), and `LoggerInterface` events.

Each test idea compares unknown-user and wrong-password responses for status, body, and timing, hits the limiter to expect 429, and checks a successful login sets `HttpOnly` and `Secure` cookies, invalidates the old session ID, and logout invalidates the session.

- [ ] **Step 2: Add the PHP reference section**

Append after the Python example in `references/a07-authentication-failures.md` a `## PHP examples` section with three links. Use descriptions matching the A01 pattern: plain hash comparison, distinguishable errors, no limit, and a session ID in the URL, paired with a slow hash verify, uniform errors, a limiter, and a regenerated server-side session cookie.

- [ ] **Step 3: Verify the task output**

Run: `test -f examples/php/vanilla/a07-authentication-failures.md && test -f examples/php/laravel/a07-authentication-failures.md && test -f examples/php/symfony/a07-authentication-failures.md && grep -c "php/.*a07-authentication-failures.md" references/a07-authentication-failures.md`
Expected: files exist and grep returns 3.

---

### Task 8: A08 Software or Data Integrity Failures PHP examples

**Files:**
- Create: `examples/php/vanilla/a08-software-or-data-integrity-failures.md`
- Create: `examples/php/laravel/a08-software-or-data-integrity-failures.md`
- Create: `examples/php/symfony/a08-software-or-data-integrity-failures.md`
- Modify: `references/a08-software-or-data-integrity-failures.md`

**Interfaces:**
- Consumes: the existing `references/a08-software-or-data-integrity-failures.md` rules.
- Produces: three PHP stack examples and a `## PHP examples` reference section.

- [ ] **Step 1: Write the three PHP examples**

All three show a vulnerable webhook handler that calls `unserialize` on the raw request body and trusts the resulting event.

The fixed versions enforce a 64 KB body limit, read raw bytes, parse and range-check `X-Timestamp` against a five-minute window, hex-decode `X-Signature`, compute `hash_hmac('sha256', $timestampHeader . '.' . $body, $secret, true)`, compare with `hash_equals`, decode JSON with `JSON_THROW_ON_ERROR`, and validate required narrow fields while rejecting extra fields. Failures are logged without the signature or secret.

Vanilla uses `file_get_contents('php://input')`, Laravel uses `$request->getContent()`, and Symfony uses `$request->getContent()` with `JsonResponse`.

Each test idea sends a valid signed body and expects 202, changes one byte and expects 401, sends an old timestamp and expects 401, sends an oversized body and expects 400 or 413, and sends a crafted serialized payload that is rejected without `unserialize`.

- [ ] **Step 2: Add the PHP reference section**

Append after the Python example in `references/a08-software-or-data-integrity-failures.md` a `## PHP examples` section with three links. Use descriptions matching the A01 pattern: a webhook that `unserialize`s the request body, paired with raw-body HMAC verification, replay window, bounded decoding, and narrow validation.

- [ ] **Step 3: Verify the task output**

Run: `test -f examples/php/vanilla/a08-software-or-data-integrity-failures.md && test -f examples/php/laravel/a08-software-or-data-integrity-failures.md && test -f examples/php/symfony/a08-software-or-data-integrity-failures.md && grep -c "php/.*a08-software-or-data-integrity-failures.md" references/a08-software-or-data-integrity-failures.md`
Expected: files exist and grep returns 3.

---

### Task 9: A09 Security Logging and Alerting Failures PHP examples

**Files:**
- Create: `examples/php/vanilla/a09-security-logging-and-alerting-failures.md`
- Create: `examples/php/laravel/a09-security-logging-and-alerting-failures.md`
- Create: `examples/php/symfony/a09-security-logging-and-alerting-failures.md`
- Modify: `references/a09-security-logging-and-alerting-failures.md`

**Interfaces:**
- Consumes: the existing `references/a09-security-logging-and-alerting-failures.md` rules.
- Produces: three PHP stack examples and a `## PHP examples` reference section.

- [ ] **Step 1: Write the three PHP examples**

Vanilla: the vulnerable handler calls `error_log("login failed for {$username} password={$password}")`; the fixed handler uses Monolog `warning('security.auth.login.failed', [...])` with fixed `event` and `reason` fields, an opaque user reference, client IP, and request ID, plus an alert callback and a generic response with the request ID.

Laravel: the vulnerable handler uses `Log::info("login failed for {$username} password={$password}")`; the fixed handler uses `Log::warning('security.auth.login.failed', [...])` and `Log::info('security.auth.login.succeeded', [...])` with the same fixed fields, alert hook, and generic response with the request ID.

Symfony: the vulnerable handler uses `$logger->info("login failed for {$username} password={$password}")`; the fixed handler uses `$logger->warning('security.auth.login.failed', [...])` and `$logger->info('security.auth.login.succeeded', [...])` with structured context and a Monolog JSON formatter note.

Each test idea captures logs, submits a failed login with a password and a username containing a newline and `password=forged`, asserts one event with no password field, an encoded username, fixed event and reason values, and asserts repeated failures trigger the alert hook.

- [ ] **Step 2: Add the PHP reference section**

Append after the Python example in `references/a09-security-logging-and-alerting-failures.md` a `## PHP examples` section with three links. Use descriptions matching the A01 pattern: a string log call that includes the password and raw username, paired with a structured Monolog security event with fixed fields and a correlation ID.

- [ ] **Step 3: Verify the task output**

Run: `test -f examples/php/vanilla/a09-security-logging-and-alerting-failures.md && test -f examples/php/laravel/a09-security-logging-and-alerting-failures.md && test -f examples/php/symfony/a09-security-logging-and-alerting-failures.md && grep -c "php/.*a09-security-logging-and-alerting-failures.md" references/a09-security-logging-and-alerting-failures.md`
Expected: files exist and grep returns 3.

---

### Task 10: A10 Mishandling of Exceptional Conditions PHP examples

**Files:**
- Create: `examples/php/vanilla/a10-mishandling-of-exceptional-conditions.md`
- Create: `examples/php/laravel/a10-mishandling-of-exceptional-conditions.md`
- Create: `examples/php/symfony/a10-mishandling-of-exceptional-conditions.md`
- Modify: `references/a10-mishandling-of-exceptional-conditions.md`

**Interfaces:**
- Consumes: the existing `references/a10-mishandling-of-exceptional-conditions.md` rules.
- Produces: three PHP stack examples and a `## PHP examples` reference section.

- [ ] **Step 1: Write the three PHP examples**

Vanilla: the vulnerable script casts a missing or invalid amount to zero, uses a `match` default that fails open for unknown modes, opens a PDO transaction without rollback after a failed update, and echoes the raw exception message; the fixed script validates with `filter_var` as a positive integer, rejects modes outside `standard` and `installment`, rolls back in a checked catch block with logged rollback errors, checks affected rows equals one, and maps errors to a generic response with a request ID.

Laravel: the vulnerable handler casts the query amount to an integer, fails open in a `match` default, leaves a `DB::beginTransaction` open after a failed update, and returns `$e->getMessage()`; the fixed handler validates, allowlists modes, uses checked rollback, verifies one row changed, and centralizes the response with a logged request ID.

Symfony: the vulnerable handler casts `$request->query->get('amount')`, fails open in a `match` default, leaves a DBAL transaction open after a failed update, and leaks the exception message; the fixed handler validates with `filter_var`, allowlists modes, uses checked rollback, verifies one row changed, and returns a generic response through an exception listener with a logged request ID.

Each test idea sends no amount, `abc`, and an unknown mode and expects 400 with a correlation ID, a logged error, and no database change, then forces a failure after the update and asserts the invoice stays unpaid and the rollback error path is covered.

- [ ] **Step 2: Add the PHP reference section**

Append after the Python example in `references/a10-mishandling-of-exceptional-conditions.md` a `## PHP examples` section with three links. Use descriptions matching the A01 pattern: a handler that ignores a parse failure, fails open on an unknown mode, and leaks the exception message, paired with strict validation, default deny, a centralized error response, and a checked rollback.

- [ ] **Step 3: Verify the task output**

Run: `test -f examples/php/vanilla/a10-mishandling-of-exceptional-conditions.md && test -f examples/php/laravel/a10-mishandling-of-exceptional-conditions.md && test -f examples/php/symfony/a10-mishandling-of-exceptional-conditions.md && grep -c "php/.*a10-mishandling-of-exceptional-conditions.md" references/a10-mishandling-of-exceptional-conditions.md`
Expected: files exist and grep returns 3.

---

### Task 11: Wire the three PHP stacks into SKILL.md and README.md

**Files:**
- Modify: `SKILL.md`
- Modify: `README.md`

**Interfaces:**
- Consumes: the completed `examples/php/{vanilla,laravel,symfony}/` files and `references/` entries from Tasks 1 through 10.
- Produces: all three PHP stacks listed in the skill router note and the README layout, category table, and example note.

- [ ] **Step 1: Update the SKILL.md language sentence**

Replace line 36 with:

```markdown
Snippets live in `examples/<lang>/<category>.md` with the same category names. Go lives in `examples/go/`, Python in `examples/python/` (Flask, psycopg, argon2-cffi, cryptography, pydantic, structlog), and PHP in `examples/php/` with three stacks: `vanilla/` (PHP 8.3, PDO/PostgreSQL, Monolog, password_hash, libsodium), `laravel/` (Laravel 11, DB/Eloquent, Monolog, password_hash, libsodium), and `symfony/` (Symfony 7, Doctrine DBAL, Security, Twig, Process, Monolog, password_hash, libsodium). Other languages can be added later as `examples/<lang>/`; the category references keep the rules language-agnostic.
```

- [ ] **Step 2: Update the README layout and category table**

Add these layout lines:

```text
examples/php/vanilla/       # Vanilla PHP examples for each category
examples/php/laravel/       # Laravel examples for each category
examples/php/symfony/       # Symfony examples for each category
```

Add a `PHP examples` column to the category table. Each cell links the three stack variants, for example `[Vanilla](...) [Laravel](...) [Symfony](...)` for A01 through A10. Update the note below the table to say each category has Go, Python, and PHP examples for vanilla, Laravel, and Symfony.

- [ ] **Step 3: Verify links and references**

Run a link check over `README.md`, `SKILL.md`, and every file in `references/`, and confirm ten `## PHP examples` sections each link the three stack files.
Expected: no missing relative targets and no unrelated reference edits.

---

### Task 12: Final Verification

**Files:**
- Verify: `SKILL.md`, `README.md`, `references/`, `examples/php/`

**Interfaces:**
- Consumes: every file produced by Tasks 1 through 11.
- Produces: evidence that the PHP example set is complete, linked, and consistent with the skill.

- [ ] **Step 1: Check file count and headings**

Run a script that asserts thirty files exist under `examples/php/{vanilla,laravel,symfony}/`, each has one each of `## Vulnerable`, `## Fixed`, `## Why it is fixed`, and `## Test idea`, and each of the ten references has one `## PHP examples` section with three stack links.
Expected: all checks pass.

- [ ] **Step 2: Check every relative link**

Run a script over `README.md`, `SKILL.md`, and `references/*.md` that verifies every local Markdown link resolves.
Expected: `missing: []`.

- [ ] **Step 3: Check frontmatter, whitespace, and diff**

Confirm `SKILL.md` still has `name: owasp-top-ten`, run `git diff --check`, and review `git diff --stat` and the full diff for unrelated changes or new em dashes.

- [ ] **Step 4: Inspect PHP snippets by stack**

Since PHP CLI is unavailable, inspect each stack's code fences for balanced braces, consistent PHP 8.3 syntax, paired code fences, and the fixed patterns named in Review Focus.

- [ ] **Step 5: Report verification**

Summarize the checks and their output. Do not commit or push unless the user asks.
