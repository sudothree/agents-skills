# A10:2025 Mishandling of Exceptional Conditions

Source: [OWASP Top 10:2025 Mishandling of Exceptional Conditions](https://top10.owasp.org/2025/A10_2025-Mishandling_of_Exceptional_Conditions/)

Mapped CWEs: [List of Mapped CWEs](https://top10.owasp.org/2025/A10_2025-Mishandling_of_Exceptional_Conditions/#list-of-mapped-cwes) on this page.

## Overview

Mishandling of exceptional conditions happens when programs fail to prevent, detect, or respond to abnormal situations, leading to crashes, unexpected behavior, or vulnerabilities. The OWASP page lists missing, poor, or incomplete input validation, late or high-level error handling, unexpected environmental states from memory, privilege, or network issues, inconsistent exception handling, and exceptions that are not handled at all, leaving the system in an unknown and unpredictable state. The page warns that mishandled conditions can lead to logic bugs, overflows, race conditions, fraudulent transactions, and memory, state, resource, timing, authentication, and authorization issues.

The page's prevention guidance:

- Catch every system error where it occurs and handle it meaningfully.
- Return an understandable error to the user, log the event, and alert when justified.
- Put a global exception handler in place for missed errors.
- Add monitoring and observability for repeated errors and attack patterns.
- Roll back partial transactions and fail closed.
- Add rate limits, resource quotas, and throttling.
- Use strict input validation and centralized error handling, logging, monitoring, and alerting; define requirements, threat model, review code, and test.

An attacker can interrupt a multi-step transaction partway and leave state corrupted when the application does not roll back, or force an error message that exposes internal details.

## What fails

The program does not prevent, detect, or respond well to abnormal situations. Failures include uncaught errors, leaked internal messages, ignored return values, missing input parameters silently defaulting, fail-open switch or permission defaults, partial transactions that are not rolled back, leaked resources after a failure, and no limits when traffic spikes. This is a new 2025 category, with 24 CWEs.

## When to apply

- Writing handlers, services, or helpers that can return an error.
- Adding validation for required or optional request fields.
- Using a `switch` or permission check with a default branch.
- Managing a transaction, file, lock, or connection with cleanup.
- Setting timeouts, request size limits, retries, quotas, or throttling.
- Adding a global recovery middleware or centralized error handler.

## Classification

| Rule group | Primary CWE | Secondary CWEs | ASVS | Notes |
|---|---|---|---|---|
| Nil pointer dereference or failed type assertion | [CWE-476](classifications/cwe-476.md) | [CWE-248](classifications/cwe-248.md) | 16.5.4 | Page cites V16.5. 16.5.1 is generic error message exposure, not nil dereference. |
| Uncaught exception or panic reaches the top-level handler | [CWE-248](classifications/cwe-248.md) | - | 16.5.4 | Page cites V16.5. |
| Fail-open default or missing parameter accepted | [CWE-636](classifications/cwe-636.md) | [CWE-234](classifications/cwe-234.md) | 16.5.3 | Page cites V16.5. |
| Raw error or stack trace returned to client | [CWE-209](classifications/cwe-209.md) | - | 16.5.1 | Page cites V16.5 and matches the user example ASVS 16.5.1. |
| Unchecked return value or ignored error | [CWE-252](classifications/cwe-252.md) | - | 16.5.3 | Page cites V16.5. |
| Improper cleanup or rollback on exception | [CWE-460](classifications/cwe-460.md) | - | 16.5.3 | Page cites V16.5. |

CWE IDs come from [List of Mapped CWEs](https://top10.owasp.org/2025/A10_2025-Mishandling_of_Exceptional_Conditions/#list-of-mapped-cwes) on the OWASP page. ASVS IDs refer to OWASP ASVS 5.0.0. CWE-476 is the nil pointer classification; ASVS 16.5.1 matches CWE-209, while nil dereference and uncaught panics map to 16.5.4.

Rules under `Category-wide controls` have no mapped CWE in this table. In Audit mode, report them with `CWE not mapped` and `ASVS not mapped` and state why. Never invent a CWE or ASVS ID.

## Principles

- Catch each error where it occurs and handle it meaningfully. Do not hide it or continue in an unknown state.
- Return an understandable generic error to the user and keep details in the server log, with a correlation ID.
- Centralize error handling so every handler maps errors the same way.
- Add a global recovery handler as a last resort. It must log the failure and return a generic response, not the stack.
- Fail closed. Unknown values, missing parameters, and failed checks deny or reject by default.
- Roll back partial transactions and check the rollback error.
- Clean up resources even when an earlier step fails.
- Validate strictly and reject missing or malformed values at the boundary.
- Add rate limits, quotas, throttling, request size limits, and timeouts.
- Check a pointer or lookup result before reading its fields.
- Use safe type assertions and reject a failed assertion with a generic bad-request error.

## Rules

### Nil pointer dereference or failed type assertion

- Check a pointer or lookup result for nil before reading fields.
- Use a safe type assertion on interface or request-derived input, and reject a failed assertion with a generic bad-request error.
- Initialize maps before writes and validate map and slice bounds from request input before indexing.

### Uncaught exception or panic reaches the top-level handler

- Add a global recovery handler as a last resort.
- Make the recovery handler log the failure and return a generic 500 with a correlation ID. Never return 200 or a stack trace.

### Fail-open default or missing parameter accepted

- Fail closed. Unknown enum values, missing parameters, and failed checks deny or reject by default.
- Validate strictly: reject missing required fields and extra or malformed values at the boundary.

### Raw error or stack trace returned to client

- Return an understandable generic error to the user and keep details in the server log.
- Attach a correlation ID so support can find the event.
- Never return a raw error string or stack trace to the client.

### Unchecked return value or ignored error

- Catch each error where it occurs and handle it meaningfully.
- Check the error from cleanup, rollback, close, and release calls instead of discarding it.

### Improper cleanup or rollback on exception

- Roll back partial transactions. Check and log the rollback error.
- Clean up resources with a checked close or release path, even when an earlier step fails.

### Category-wide controls

- Centralize error handling in one place so every handler maps errors the same way.
- Add rate limits, quotas, throttling, request size limits, and timeouts so abnormal conditions do not become resource exhaustion.
- Monitor repeated errors and patterns that suggest an attack, and trigger an alert.
- Add tests for missing parameters, unknown enum values, and a failure in the middle of a transaction.

## During coding checklist

- [ ] Is every returned error checked, including from cleanup and rollback?
- [ ] Does a missing or unknown input reject instead of taking a permissive default?
- [ ] Does the client see a generic message with a correlation ID?
- [ ] Is an uncaught exception or fatal error recovered and logged without a stack trace?
- [ ] Is a partial transaction or resource change rolled back on failure?
- [ ] Are request size, timeouts, and retries bounded?

## Language notes

### Go

- Use `recover` in a top-level middleware, log the panic, and return a generic 500.
- Check every returned error. Do not discard errors with `_ =`.
- Use `errors.Is` and `errors.As` for error classification.
- Use comma-ok for type assertions and check map keys before indexing.
- Use `defer tx.Rollback()` and check the rollback error. Use `io.LimitReader` and `context.WithTimeout` for bounds.

### Python

- Catch specific exceptions. Do not use a bare `except` or `except Exception: pass`.
- Return a generic error and log the detail with a correlation ID. Do not return `str(exc)`.
- Use `try/finally` or a context manager for cleanup.
- Use a transaction context and roll back on failure.
- Set request size limits and timeouts on the client and server.

### PHP

- Catch `Throwable` at the top level and return a generic error with a correlation ID. Do not return `$e->getMessage()`.
- Do not use an empty `catch` block.
- Use `finally` for cleanup and a transaction wrapper for rollback.
- Laravel uses `DB::transaction`. Symfony uses DBAL transactions.
- Set request size limits, `max_execution_time`, and client timeouts.

### JavaScript

- Node.js and Next.js reject missing or unknown values by default, catch errors in one top-level handler, and return a generic body with a correlation ID.
- Check every promise and response, roll back partial work, release resources in `finally` blocks, and set timeouts and body size limits.
- React wraps routes in an error boundary, checks `response.ok`, guards null values and missing switch defaults, and cleans up effects and subscriptions.
- Never return `err.stack`, `err.message`, or internal details to the browser.

## Go example

[A10 Go example](../../examples/go/a10-mishandling-of-exceptional-conditions/a10-mishandling-of-exceptional-conditions.md): a handler that ignores a parse error, fails open in a default branch, and leaks `err.Error()`, paired with strict validation, default deny, a centralized error response, and a checked rollback.

## Python example

[A10 Python example](../../examples/python/a10-mishandling-of-exceptional-conditions/a10-mishandling-of-exceptional-conditions.md): a Flask handler that ignores a parse error, fails open on an unknown mode, and leaks `str(exc)`, paired with strict validation, default deny, a centralized error response, and a checked rollback.

## PHP examples

- [A10 Vanilla PHP example](../../examples/php/vanilla/a10-mishandling-of-exceptional-conditions/a10-mishandling-of-exceptional-conditions.md): a handler that ignores a parse failure, fails open on an unknown mode, and leaks the exception message, paired with strict validation, default deny, a centralized error response, and a checked rollback.
- [A10 Laravel example](../../examples/php/laravel/a10-mishandling-of-exceptional-conditions/a10-mishandling-of-exceptional-conditions.md): a handler that ignores a parse failure, fails open on an unknown mode, and leaks the exception message, paired with strict validation, default deny, a centralized error response, and a checked rollback.
- [A10 Symfony example](../../examples/php/symfony/a10-mishandling-of-exceptional-conditions/a10-mishandling-of-exceptional-conditions.md): a handler that ignores a parse failure, fails open on an unknown mode, and leaks the exception message, paired with strict validation, default deny, a centralized error response, and a checked rollback.

## JavaScript examples

- [A10 Node.js example](../../examples/javascript/node/a10-mishandling-of-exceptional-conditions/a10-mishandling-of-exceptional-conditions.md): a fail-open default, ignored parse error, and raw stack trace, paired with strict validation, generic errors, and checked cleanup.
- [A10 Next.js example](../../examples/javascript/nextjs/a10-mishandling-of-exceptional-conditions/a10-mishandling-of-exceptional-conditions.md): a route handler that returns `err.stack` and ignores a failed parse, paired with strict defaults and a generic error response.
- [A10 React example](../../examples/javascript/react/a10-mishandling-of-exceptional-conditions/a10-mishandling-of-exceptional-conditions.md): a missing error boundary, ignored `response.ok`, and null state access, paired with a boundary, checked response, and generic UI error.

## Audit checklist

### Nil pointer dereference or failed type assertion

- [ ] Is every pointer or lookup result checked for nil before its fields are read?
- [ ] Does every type assertion use a safe form, and does a failed assertion return an error instead of panicking?
- [ ] Are maps initialized before writes and are request-derived indexes checked against slice or map bounds?

### Uncaught exception or panic reaches the top-level handler

- [ ] Does the recovery handler return 500 with a correlation ID rather than 200 or a stack trace?

### Fail-open default or missing parameter accepted

- [ ] Does any `switch` default grant access or continue with zero values?
- [ ] Are missing parameters silently defaulted?

### Raw error or stack trace returned to client

- [ ] Does any handler return a raw error string or a stack trace to the client?

### Unchecked return value or ignored error

- [ ] Are errors ignored with a discarded value, an empty error branch, or a write after a failure?

### Improper cleanup or rollback on exception

- [ ] Are transactions rolled back on every error path, with the rollback error checked?

### Category-wide controls

- [ ] Are there unbounded body reads, no timeouts, or no resource limits?

## Grep hints

| Language | Patterns |
|---|---|
| Go | `http.Error(w, err.Error()`, `_ =`, `if err != nil { }`, `panic(`, `recover()`, `debug.Stack()`, `switch`, `default:`, `.(`, `return nil, nil`, `make(map`, `Rollback()`, `defer`, `ReadAll`, `ParseInt` |
| Python | `except:`, `except Exception as e`, `str(exc)`, `raise`, `finally`, `with open`, `commit`, `rollback`, `json.loads`, `int(`, `timeout=` |
| PHP | `catch (`, `getMessage()`, `finally`, `DB::transaction`, `rollback`, `json_decode`, `set_time_limit`, `max_execution_time` |

## Common mistakes

- Returning the raw database or parse error in the HTTP body.
- Ignoring a rollback error, or skipping rollback on one return path.
- Writing a default branch that returns success for an access check.
- Letting a parse failure fall through as zero.
- Reading a request body without a maximum.
- Recovering from a failure and returning 200 or the stack trace.

## CWE coverage

Source: [List of Mapped CWEs](https://top10.owasp.org/2025/A10_2025-Mishandling_of_Exceptional_Conditions/#list-of-mapped-cwes), fetched 2026-12-22. 24 CWEs.

| CWE | Title | Status | Rule group | ASVS | File |
|---|---|---|---|---|---|
| CWE-209 | Generation of Error Message Containing Sensitive Information | Rule group | Raw error or stack trace returned to client | 16.5.1 | [cwe-209](classifications/cwe-209.md) |
| CWE-215 | Insertion of Sensitive Information Into Debugging Code | Variant | Raw error or stack trace returned to client | 16.5.1 | [cwe-215](classifications/cwe-215.md) |
| CWE-234 | Failure to Handle Missing Parameter | Rule group | Fail-open default or missing parameter accepted | 16.5.3 | [cwe-234](classifications/cwe-234.md) |
| CWE-235 | Improper Handling of Extra Parameters | Coverage only | - | ASVS not mapped | [cwe-235](classifications/cwe-235.md) |
| CWE-248 | Uncaught Exception | Rule group | Uncaught exception or panic reaches the top-level handler | 16.5.4 | [cwe-248](classifications/cwe-248.md) |
| CWE-252 | Unchecked Return Value | Rule group | Unchecked return value or ignored error | 16.5.3 | [cwe-252](classifications/cwe-252.md) |
| CWE-274 | Improper Handling of Insufficient Privileges | Coverage only | - | ASVS not mapped | [cwe-274](classifications/cwe-274.md) |
| CWE-280 | Improper Handling of Insufficient Permissions or Privileges | Coverage only | - | ASVS not mapped | [cwe-280](classifications/cwe-280.md) |
| CWE-369 | Divide By Zero | Coverage only | - | ASVS not mapped | [cwe-369](classifications/cwe-369.md) |
| CWE-390 | Detection of Error Condition Without Action | Variant | Unchecked return value or ignored error | 16.5.3 | [cwe-390](classifications/cwe-390.md) |
| CWE-391 | Unchecked Error Condition | Variant | Unchecked return value or ignored error | 16.5.3 | [cwe-391](classifications/cwe-391.md) |
| CWE-394 | Unexpected Status Code or Return Value | Coverage only | - | ASVS not mapped | [cwe-394](classifications/cwe-394.md) |
| CWE-396 | Declaration of Catch for Generic Exception | Coverage only | - | ASVS not mapped | [cwe-396](classifications/cwe-396.md) |
| CWE-397 | Declaration of Throws for Generic Exception | Coverage only | - | ASVS not mapped | [cwe-397](classifications/cwe-397.md) |
| CWE-460 | Improper Cleanup on Thrown Exception | Rule group | Improper cleanup or rollback on exception | 16.5.3 | [cwe-460](classifications/cwe-460.md) |
| CWE-476 | NULL Pointer Dereference | Rule group | Nil pointer dereference or failed type assertion | 16.5.4 | [cwe-476](classifications/cwe-476.md) |
| CWE-478 | Missing Default Case in Multiple Condition Expression | Variant | Fail-open default or missing parameter accepted | 16.5.3 | [cwe-478](classifications/cwe-478.md) |
| CWE-484 | Omitted Break Statement in Switch | Variant | Fail-open default or missing parameter accepted | 16.5.3 | [cwe-484](classifications/cwe-484.md) |
| CWE-550 | Server-generated Error Message Containing Sensitive Information | Variant | Raw error or stack trace returned to client | 16.5.1 | [cwe-550](classifications/cwe-550.md) |
| CWE-636 | Not Failing Securely ('Failing Open') | Rule group | Fail-open default or missing parameter accepted | 16.5.3 | [cwe-636](classifications/cwe-636.md) |
| CWE-703 | Improper Check or Handling of Exceptional Conditions | Coverage only | - | ASVS not mapped | [cwe-703](classifications/cwe-703.md) |
| CWE-754 | Improper Check for Unusual or Exceptional Conditions | Coverage only | - | ASVS not mapped | [cwe-754](classifications/cwe-754.md) |
| CWE-755 | Improper Handling of Exceptional Conditions | Coverage only | - | ASVS not mapped | [cwe-755](classifications/cwe-755.md) |
| CWE-756 | Missing Custom Error Page | Coverage only | - | ASVS not mapped | [cwe-756](classifications/cwe-756.md) |
