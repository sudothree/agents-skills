# A07:2025 Authentication Failures

Source: [OWASP Top 10:2025 Authentication Failures](https://top10.owasp.org/2025/A07_2025-Authentication_Failures/)

Mapped CWEs: [List of Mapped CWEs](https://top10.owasp.org/2025/A07_2025-Authentication_Failures/#list-of-mapped-cwes) on this page.

## Overview

Authentication failures happen when a system accepts an invalid or incorrect user as legitimate. The OWASP page lists credential stuffing and password spray, brute force and scripted attacks, default or weak passwords, breached credentials reused at signup, weak recovery and forgot-password flows, plaintext or weakly hashed password stores, missing or ineffective MFA, session identifiers exposed in a URL or hidden field, the same session reused after login, sessions not invalidated on logout or inactivity, and credentials accepted without checking scope, audience, or intended use.

The page's prevention guidance:

- Use MFA where possible and enable password managers.
- Do not ship default credentials, especially for administrators.
- Check weak and breached passwords at registration and change.
- Align password policy with NIST 800-63b and do not require periodic rotation without suspicion of breach.
- Use uniform messages for all outcomes to prevent account enumeration.
- Limit or delay failed login attempts and log failures and alert on attacks.
- Use a secure server-side session manager, generate a new random session ID after login, keep it in a secure cookie, and invalidate sessions on logout and timeouts.
- Validate the intended use and claims of credentials, including JWT `aud`, `iss`, and scopes.

An attacker can reuse a breached credentials list in a credential stuffing attack, or adjust common passwords in a password spray against a login without limits or MFA.

## What fails

An attacker authenticates as another user, or as no user at all. Common causes: default or weak credentials, credential stuffing with no limits, account enumeration through differing responses, predictable or exposed session IDs, sessions that survive logout, and tokens accepted without checking audience, issuer, or expiry. The 2025 edition renamed the category from "Identification and Authentication Failures" to match its 36 CWEs and the broader scope.

## When to apply

- Login, logout, registration, password reset, email verification, or MFA flows.
- Password policy, password hashing verification, or breached-password checks.
- Session ID issuance, cookie flags, idle or absolute timeouts, and session rotation.
- JWT or opaque token validation, audience, issuer, and scopes.
- Adding a new auth provider or third-party sign-in.

## Classification

| Rule group | Primary CWE | Secondary CWEs | ASVS | Notes |
|---|---|---|---|---|
| Excessive authentication attempts | [CWE-307](classifications/cwe-307.md) | - | 6.3.1 | Page cites no ASVS chapter; requirement from ASVS V6.3. |
| Hardcoded or default credentials | [CWE-798](classifications/cwe-798.md) | - | 13.3.1 | Page cites no ASVS chapter; secret handling is V13.3.1. Default accounts are 6.3.2. |
| Session fixation and token rotation | [CWE-384](classifications/cwe-384.md) | - | 7.2.4 | Page cites no ASVS chapter; requirement from ASVS V7.2. |
| Weak password policy | [CWE-521](classifications/cwe-521.md) | - | 6.2.1 | Page cites no ASVS chapter; requirement from ASVS V6.2. |
| Weak password recovery flow | [CWE-640](classifications/cwe-640.md) | - | 6.4.3 | Page cites no ASVS chapter; requirement from ASVS V6.4. |
| Incorrect authentication algorithm or token algorithm | [CWE-303](classifications/cwe-303.md) | - | 9.1.2 | Page cites no ASVS chapter; token algorithm allowlist is V9.1.2. |
| Token audience or purpose not validated | [CWE-287](classifications/cwe-287.md) | - | 9.2.3 | Page cites no ASVS chapter; audience validation is V9.2.3. |

CWE IDs come from [List of Mapped CWEs](https://top10.owasp.org/2025/A07_2025-Authentication_Failures/#list-of-mapped-cwes) on the OWASP page. The page cites no ASVS chapter; ASVS IDs are taken directly from OWASP ASVS 5.0.0.

Rules under `Category-wide controls` have no mapped CWE in this table. In Audit mode, report them with `CWE not mapped` and `ASVS not mapped` and state why. Never invent a CWE or ASVS ID.

## Principles

- Enforce MFA for accounts that can access sensitive data or admin functions.
- Never ship default credentials, especially for admin accounts.
- Check new and changed passwords against weak-password lists and breached-credential lists.
- Align length, complexity, and rotation with NIST SP 800-63B.
- Keep registration, recovery, and API responses uniform so they do not reveal whether an account exists.
- Limit and delay failed logins per account and per source.
- Issue a new high-entropy session ID at login and invalidate the old one.
- Set session cookies `HttpOnly`, `Secure`, and `SameSite`.
- Validate token audience, issuer, algorithm, signature, and expiry.
- Make password reset tokens random, short-lived, single use, and invalidated after use.

## Rules

### Excessive authentication attempts

- Limit and delay failed logins per account and per source, without letting the limiter become a denial-of-service tool.
- Log failures and alert on credential stuffing or brute force.

### Hardcoded or default credentials

- Never ship default credentials, especially for admin accounts.

### Session fixation and token rotation

- Issue a new high-entropy session ID at login from a server-side session manager. Never place session IDs in URLs.
- Rotate the session ID on login and reauthentication and terminate the previous session ID.
- Set cookies `HttpOnly`, `Secure`, and `SameSite`. Invalidate server-side sessions on logout, idle timeout, and absolute timeout.

### Weak password policy

- Check new and changed passwords against weak-password lists and breached-credential lists.
- Align length, complexity, and rotation with NIST SP 800-63B. Do not force rotation without suspicion of breach, and force a reset when breach is suspected.

### Weak password recovery flow

- Make password reset tokens random, short-lived, single use, and invalidated after use or password change.
- Keep recovery responses uniform so they do not reveal whether an account exists.

### Incorrect authentication algorithm or token algorithm

- Restrict JWT verification to an explicit algorithm allowlist.
- Reject `alg: none` and algorithm confusion.
- Compare password hashes and token values in constant time.

### Token audience or purpose not validated

- Validate token audience and issuer (`aud`, `iss`), signature, and expiry.
- Keep access tokens short-lived and use refresh tokens with revocation for long sessions.

### Category-wide controls

- Enforce MFA for accounts that can access sensitive data or admin functions.
- Prefer a trusted premade authentication system over writing one.
- Keep registration, recovery, and API responses uniform.
- Run a dummy password hash for unknown users and keep status, body, and response timing uniform.

## During coding checklist

- [ ] Are unknown-user and wrong-password paths identical in status, body, and timing?
- [ ] Are failed attempts limited and delayed without locking out the whole service?
- [ ] Is the session ID regenerated on login and invalidated on logout?
- [ ] Are cookie flags set and is the session ID absent from URLs?
- [ ] Are token `aud`, `iss`, signature, and expiry all checked?
- [ ] Is every login failure logged as a security event?

## Language notes

### Go

- Use `bcrypt` or `argon2` and `subtle.ConstantTimeCompare` for password verification.
- Use `http.SetCookie` with `HttpOnly`, `Secure`, and `SameSite`, and rotate the session ID on login.
- Use `jwt.ParseWithClaims` with `jwt.WithValidMethods` to enforce an algorithm allowlist.
- Validate `aud`, `iss`, and `ExpiresAt` on every token.

### Python

- Use `argon2-cffi` or `bcrypt` and `hmac.compare_digest` for password verification.
- Use a server-side session store and rotate the session ID on login.
- Set `httponly`, `secure`, and `samesite` on the session cookie.
- Decode JWTs with an explicit `algorithms` allowlist and validate `aud`, `iss`, and expiry.

### PHP

- Use `password_verify` and `hash_equals` for password and token comparison.
- Use `session_regenerate_id(true)` on login and `session_set_cookie_params` with `httponly`, `secure`, and `samesite`.
- Use a JWT library with an explicit algorithm allowlist and validate `aud`, `iss`, and expiry.
- Laravel uses the `Auth` guard and session regeneration. Symfony uses the security bundle and session strategy.

### JavaScript

- Node.js and Next.js store passwords with Argon2id, compare uniformly for unknown users, and rate limit login attempts.
- Set session cookies with `HttpOnly`, `Secure`, and `SameSite`; regenerate the session on login and rotate tokens on logout.
- Validate token audience, issuer, and expiry on the server; keep refresh tokens out of `localStorage`.
- React stores short-lived tokens with expiry handling; do not ship default or hardcoded credentials in the bundle.

## Go example

[A07 Go example](../../examples/go/a07-authentication-failures/a07-authentication-failures.md): a login handler with plain comparison, distinguishable errors, no limits, and a URL session ID, paired with constant-time verification, uniform errors, a limiter, and a rotated session cookie.

## Python example

[A07 Python example](../../examples/python/a07-authentication-failures/a07-authentication-failures.md): a Flask login with plain hash comparison, distinguishable errors, no limit, and a session ID in the URL, paired with Argon2 verify, uniform errors, a limiter, and a server-side session cookie.

## PHP examples

- [A07 Vanilla PHP example](../../examples/php/vanilla/a07-authentication-failures/a07-authentication-failures.md): a login handler with plain hash comparison, distinguishable errors, no limit, and a session ID in the URL, paired with a slow hash verify, uniform errors, a limiter, and a regenerated server-side session cookie.
- [A07 Laravel example](../../examples/php/laravel/a07-authentication-failures/a07-authentication-failures.md): a login handler with plain hash comparison, distinguishable errors, no limit, and a session ID in the URL, paired with a slow hash verify, uniform errors, a limiter, and a regenerated server-side session cookie.
- [A07 Symfony example](../../examples/php/symfony/a07-authentication-failures/a07-authentication-failures.md): a login handler with plain hash comparison, distinguishable errors, no limit, and a session ID in the URL, paired with a slow hash verify, uniform errors, a limiter, and a regenerated server-side session cookie.

## JavaScript examples

- [A07 Node.js example](../../examples/javascript/node/a07-authentication-failures/a07-authentication-failures.md): a weak hash compare, distinguishable login errors, and no limit, paired with Argon2id, uniform errors, and rate limiting.
- [A07 Next.js example](../../examples/javascript/nextjs/a07-authentication-failures/a07-authentication-failures.md): a weak session flow and missing token validation in Next.js, paired with regenerated cookies, rotation, and server checks.
- [A07 React example](../../examples/javascript/react/a07-authentication-failures/a07-authentication-failures.md): a long-lived token in `localStorage` and client-only password checks, paired with short expiry, logout, and server validation.

## Audit checklist

### Excessive authentication attempts

- [ ] Are failed logins limited per account and per source?
- [ ] Does the limiter avoid a lockout that denies service to real users?

### Hardcoded or default credentials

- [ ] Are default or shared credentials present in code, compose, or seed data?

### Session fixation and token rotation

- [ ] Do sessions survive logout or password change?
- [ ] Is the session ID rotated on login and reauthentication, with the previous ID terminated?
- [ ] Do session cookies set `HttpOnly`, `Secure`, and `SameSite`?

### Weak password policy

- [ ] Are new or changed passwords checked against weak and breached password lists?

### Weak password recovery flow

- [ ] Can an anonymous caller reset a password, enumerate users, or replay a reset token?
- [ ] Are password reset tokens short-lived, single use, and invalidated after use or password change?

### Incorrect authentication algorithm or token algorithm

- [ ] Does JWT verification restrict algorithms to an allowlist and reject `alg: none`?
- [ ] Is algorithm confusion prevented, including a change from asymmetric to symmetric verification?

### Token audience or purpose not validated

- [ ] Are JWT claims and expiry checked, including `aud` and `iss`?
- [ ] Does every token check its intended purpose and scope?

### Category-wide controls

- [ ] Do unknown-user and wrong-password paths run equivalent work and return the same status, body, and timing?
- [ ] Are credentials compared with a slow hash verify or a constant-time comparison?
- [ ] Is every login failure logged as a security event?

## Grep hints

| Language | Patterns |
|---|---|
| Go | `==`, `subtle.ConstantTimeCompare`, `bcrypt.CompareHashAndPassword`, `argon2`, `SetCookie`, `jwt.Parse`, `jwt.WithValidMethods`, `jwt.SigningMethodNone`, `aud`, `iss` |
| Python | `==`, `hmac.compare_digest`, `argon2`, `bcrypt`, `session`, `set_cookie`, `jwt.decode`, `algorithms=`, `aud`, `iss` |
| PHP | `==`, `hash_equals`, `password_verify`, `session_regenerate_id`, `session_set_cookie_params`, `JWT::decode`, `$allowed_algs`, `aud`, `iss` |

## Common mistakes

- Returning "user not found" or "wrong password" as separate messages.
- Storing a session ID in a query parameter or a local storage token instead of a cookie.
- Comparing password hashes with `==` or normalizing them before verify.
- Accepting a JWT based on signature alone, ignoring `aud`, `iss`, and expiry.
- Locking an account after three failures, which lets an attacker lock out real users.
- Sending a reset link by email without single use or expiry.

## CWE coverage

Source: [List of Mapped CWEs](https://top10.owasp.org/2025/A07_2025-Authentication_Failures/#list-of-mapped-cwes), fetched 2026-12-22. 36 CWEs.

| CWE | Title | Status | Rule group | ASVS | File |
|---|---|---|---|---|---|
| CWE-258 | Empty Password in Configuration File | Variant | Hardcoded or default credentials | 13.3.1 | [cwe-258](classifications/cwe-258.md) |
| CWE-259 | Use of Hard-coded Password | Variant | Hardcoded or default credentials | 13.3.1 | [cwe-259](classifications/cwe-259.md) |
| CWE-287 | Improper Authentication | Rule group | Token audience or purpose not validated | 9.2.3 | [cwe-287](classifications/cwe-287.md) |
| CWE-288 | Authentication Bypass Using an Alternate Path or Channel | Coverage only | - | ASVS not mapped | [cwe-288](classifications/cwe-288.md) |
| CWE-289 | Authentication Bypass by Alternate Name | Coverage only | - | ASVS not mapped | [cwe-289](classifications/cwe-289.md) |
| CWE-290 | Authentication Bypass by Spoofing | Coverage only | - | ASVS not mapped | [cwe-290](classifications/cwe-290.md) |
| CWE-291 | Reliance on IP Address for Authentication | Coverage only | - | ASVS not mapped | [cwe-291](classifications/cwe-291.md) |
| CWE-293 | Using Referer Field for Authentication | Coverage only | - | ASVS not mapped | [cwe-293](classifications/cwe-293.md) |
| CWE-294 | Authentication Bypass by Capture-replay | Coverage only | - | ASVS not mapped | [cwe-294](classifications/cwe-294.md) |
| CWE-295 | Improper Certificate Validation | Coverage only | - | ASVS not mapped | [cwe-295](classifications/cwe-295.md) |
| CWE-297 | Improper Validation of Certificate with Host Mismatch | Coverage only | - | ASVS not mapped | [cwe-297](classifications/cwe-297.md) |
| CWE-298 | Improper Validation of Certificate with Host Mismatch | Coverage only | - | ASVS not mapped | [cwe-298](classifications/cwe-298.md) |
| CWE-299 | Improper Validation of Certificate with Host Mismatch | Coverage only | - | ASVS not mapped | [cwe-299](classifications/cwe-299.md) |
| CWE-300 | Channel Accessible by Non-Endpoint | Coverage only | - | ASVS not mapped | [cwe-300](classifications/cwe-300.md) |
| CWE-302 | Authentication Bypass by Assumed-Immutable Data | Coverage only | - | ASVS not mapped | [cwe-302](classifications/cwe-302.md) |
| CWE-303 | Incorrect Implementation of Authentication Algorithm | Rule group | Incorrect authentication algorithm or token algorithm | 9.1.2 | [cwe-303](classifications/cwe-303.md) |
| CWE-304 | Missing Critical Step in Authentication | Coverage only | - | ASVS not mapped | [cwe-304](classifications/cwe-304.md) |
| CWE-305 | Authentication Bypass by Primary Weakness | Coverage only | - | ASVS not mapped | [cwe-305](classifications/cwe-305.md) |
| CWE-306 | Missing Authentication for Critical Function | Coverage only | - | ASVS not mapped | [cwe-306](classifications/cwe-306.md) |
| CWE-307 | Improper Restriction of Excessive Authentication Attempts | Rule group | Excessive authentication attempts | 6.3.1 | [cwe-307](classifications/cwe-307.md) |
| CWE-308 | Use of Single-factor Authentication | Coverage only | - | ASVS not mapped | [cwe-308](classifications/cwe-308.md) |
| CWE-309 | Use of Password System for Primary Authentication | Coverage only | - | ASVS not mapped | [cwe-309](classifications/cwe-309.md) |
| CWE-346 | Origin Validation Error | Coverage only | - | ASVS not mapped | [cwe-346](classifications/cwe-346.md) |
| CWE-350 | Reliance on Reverse DNS Resolution for a Security-Critical Action | Coverage only | - | ASVS not mapped | [cwe-350](classifications/cwe-350.md) |
| CWE-384 | Session Fixation | Rule group | Session fixation and token rotation | 7.2.4 | [cwe-384](classifications/cwe-384.md) |
| CWE-521 | Weak Password Requirements | Rule group | Weak password policy | 6.2.1 | [cwe-521](classifications/cwe-521.md) |
| CWE-613 | Insufficient Session Expiration | Variant | Session fixation and token rotation | 7.2.4 | [cwe-613](classifications/cwe-613.md) |
| CWE-620 | Unverified Password Change | Coverage only | - | ASVS not mapped | [cwe-620](classifications/cwe-620.md) |
| CWE-640 | Weak Password Recovery Mechanism for Forgotten Password | Rule group | Weak password recovery flow | 6.4.3 | [cwe-640](classifications/cwe-640.md) |
| CWE-798 | Use of Hard-coded Credentials | Rule group | Hardcoded or default credentials | 13.3.1 | [cwe-798](classifications/cwe-798.md) |
| CWE-940 | Improper Verification of Source of a Communication Channel | Coverage only | - | ASVS not mapped | [cwe-940](classifications/cwe-940.md) |
| CWE-941 | Incorrectly Specified Destination in a Communication Channel | Coverage only | - | ASVS not mapped | [cwe-941](classifications/cwe-941.md) |
| CWE-1390 | Weak Authentication | Coverage only | - | ASVS not mapped | [cwe-1390](classifications/cwe-1390.md) |
| CWE-1391 | Use of Weak Credentials | Coverage only | - | ASVS not mapped | [cwe-1391](classifications/cwe-1391.md) |
| CWE-1392 | Use of Default Credentials | Variant | Hardcoded or default credentials | 13.3.1 | [cwe-1392](classifications/cwe-1392.md) |
| CWE-1393 | Use of Default Password | Variant | Hardcoded or default credentials | 13.3.1 | [cwe-1393](classifications/cwe-1393.md) |
