# A09:2025 Security Logging and Alerting Failures

Source: [OWASP Top 10:2025 Security Logging and Alerting Failures](https://top10.owasp.org/2025/A09_2025-Security_Logging_and_Alerting_Failures/)

Mapped CWEs: [List of Mapped CWEs](https://top10.owasp.org/2025/A09_2025-Security_Logging_and_Alerting_Failures/#list-of-mapped-cwes) on this page.

## Overview

Security logging and alerting failures occur when an application does not record or alert on security-relevant events. The OWASP page lists auditable events such as logins, failed logins, and high-value transactions not logged or logged inconsistently, unclear warnings and errors, unprotected log integrity, logs stored only locally or not backed up, missing monitoring and alert thresholds, missing escalation or response playbooks, alerts not reviewed, DAST and penetration tests not triggering alerts, inability to detect active attacks in real time, sensitive information visible or logged, log injection when data is not encoded, and errors missed so the system does not know to log them.

The page's prevention guidance:

- Log login, access-control, and server-side input-validation failures with enough user context.
- Log success and failure of every security control.
- Use a format log management tools can consume and encode log data against injection.
- Protect audit trails with integrity controls such as append-only tables.
- Roll back failed transactions and fail closed.
- Alert on suspicious behavior and define monitoring, alerting, and response playbooks.
- Add low-false-positive traps such as honeytokens, train developers, and prepare incident response.

An attacker can access or modify sensitive records while the application has no logging or monitoring, so the breach stays undetected for a long period.

## What fails

Attacks and failures go unseen because the application does not log security events, does not alert on them, or lets logs be forged or deleted. Common causes: no log line for a failed login or denied request, unstructured strings with raw input, credentials in log fields, no retention, no alerting path, and audit data that can be edited. The 2025 edition renamed the category to emphasize alerting, not only collection.

## When to apply

- Adding a handler, middleware, or service that can deny, validate, or authenticate a request.
- Writing log lines around authentication, authorization, or input failures.
- Adding an audit trail or event stream for state changes.
- Editing monitoring, metrics, alert rules, or incident response hooks.
- Introducing a logger or changing log format.

## Classification

| Rule group | Primary CWE | Secondary CWEs | ASVS | Notes |
|---|---|---|---|---|
| Unencoded user input in logs (log injection) | [CWE-117](classifications/cwe-117.md) | - | 16.4.1 | Page cites V16. |
| Sensitive data or credentials in logs | [CWE-532](classifications/cwe-532.md) | - | 16.2.5 | Page cites V16. |
| Insufficient logging of authentication events | [CWE-778](classifications/cwe-778.md) | - | 16.3.1 | Page cites V16. |
| Missing security-relevant authorization events | [CWE-223](classifications/cwe-223.md) | - | 16.3.2 | Page cites V16. |

CWE IDs come from [List of Mapped CWEs](https://top10.owasp.org/2025/A09_2025-Security_Logging_and_Alerting_Failures/#list-of-mapped-cwes) on the OWASP page. ASVS IDs refer to OWASP ASVS 5.0.0. The page H1 uses "Security Logging & Alerting Failures"; the skill title uses "Security Logging and Alerting Failures".

Rules under `Category-wide controls` have no mapped CWE in this table. In Audit mode, report them with `CWE not mapped` and `ASVS not mapped` and state why. Never invent a CWE or ASVS ID.

## Principles

- Log every login, access-control, and server-side input-validation failure with enough user and request context to investigate.
- Log each security control whether it succeeds or fails, with a fixed event name and reason.
- Emit structured logs in a format log management tools can parse.
- Encode user-controlled data before logging it, so newlines and field separators cannot forge entries.
- Never log passwords, tokens, session IDs, secrets, or full sensitive payloads.
- Give transactions an audit trail with integrity controls.
- Roll back and retry interrupted transactions and fail closed.
- Alert on suspicious patterns with a written use case and a response playbook.
- Have an incident response plan and teach developers to recognize and report attacks.

## Rules

### Unencoded user input in logs (log injection)

- Encode user-controlled data before logging it, so newlines and field separators cannot forge entries or inject into downstream systems.
- Use structured logging with fixed keys and logger-side encoding. Do not format user input into a message string.

### Sensitive data or credentials in logs

- Never log passwords, tokens, session IDs, secrets, or full sensitive payloads.
- Never log `Authorization` headers or complete request bodies that can carry credentials. Use opaque references or masked fields.

### Insufficient logging of authentication events

- Log every login outcome, including success and failure, with a fixed event name and reason.
- Include early-return paths in the login and authentication flow.

### Missing security-relevant authorization events

- Log every access-control denial and server-side input-validation failure.
- Emit an event when a security control returns an error, and wire repeated failures to the alert hook.

### Category-wide controls

- Retain logs long enough for delayed forensics and access after an incident.
- Give transactions an audit trail with integrity controls, such as append-only tables that prevent tampering and deletion.
- Roll back and retry interrupted transactions and fail closed.
- Alert on suspicious patterns with a written use case and a response playbook, for example repeated login failures or access-control denials.
- Have an incident response plan and teach developers to recognize and report attacks.

## During coding checklist

- [ ] Does each denied or failed security path emit a security event with a fixed name and reason?
- [ ] Does the event avoid secrets, tokens, and full PII?
- [ ] Is user-controlled data kept out of field names and encoded in values?
- [ ] Is there a correlation ID shared with the client-facing error?
- [ ] Does a repeated pattern reach an alert, not just a log line?
- [ ] Does the change add a test that inspects the emitted event?

## Language notes

### Go

- Use `log/slog` with fixed keys and `slog.WarnContext` or `slog.ErrorContext`.
- Do not format user input into `log.Printf` or `fmt.Printf` lines.
- Use a correlation ID field shared with the client-facing error.
- Keep secrets and `Authorization` headers out of log attributes.

### Python

- Use `structlog` or a structured logger with fixed fields.
- Do not use `print` or an f-string with secrets or raw user input.
- Use a correlation ID field shared with the client-facing error.
- Keep secrets and `Authorization` headers out of log fields.

### PHP

- Use Monolog with a structured context array. Laravel uses `Log::warning` and Symfony uses `LoggerInterface`.
- Do not interpolate user input or secrets into the message string.
- Use a correlation ID field shared with the client-facing error.
- Keep secrets and `Authorization` headers out of the context array.

### JavaScript

- Node.js and Next.js log authentication outcomes, authorization denials, and validation failures with structured `pino` fields and a correlation ID.
- Redact or omit tokens, passwords, cookies, and sensitive personal data from logs and error reports.
- Encode user input before writing it to log fields; never concatenate it into a log line.
- React: do not log tokens or full API error objects to the console or client telemetry; send only generic events.

## Go example

[A09 Go example](../../examples/go/a09-security-logging-and-alerting-failures/a09-security-logging-and-alerting-failures.md): raw `fmt.Printf` logging with user input and no event, paired with a structured `slog` security event with fixed fields and a correlation ID.

## Python example

[A09 Python example](../../examples/python/a09-security-logging-and-alerting-failures/a09-security-logging-and-alerting-failures.md): a `print` call that logs the password and raw username, paired with a structured `structlog` event with fixed fields and a correlation ID.

## PHP examples

- [A09 Vanilla PHP example](../../examples/php/vanilla/a09-security-logging-and-alerting-failures/a09-security-logging-and-alerting-failures.md): a string `error_log` call that includes the password and raw username, paired with a structured Monolog security event with fixed fields and a correlation ID.
- [A09 Laravel example](../../examples/php/laravel/a09-security-logging-and-alerting-failures/a09-security-logging-and-alerting-failures.md): a string `Log::info` call that includes the password and raw username, paired with a structured Monolog security event with fixed fields and a correlation ID.
- [A09 Symfony example](../../examples/php/symfony/a09-security-logging-and-alerting-failures/a09-security-logging-and-alerting-failures.md): a string logger call that includes the password and raw username, paired with a structured Monolog security event with fixed fields and a correlation ID.

## JavaScript examples

- [A09 Node.js example](../../examples/javascript/node/a09-security-logging-and-alerting-failures/a09-security-logging-and-alerting-failures.md): logs that include the password and omit auth failures, paired with structured fields, redaction, and an alert counter.
- [A09 Next.js example](../../examples/javascript/nextjs/a09-security-logging-and-alerting-failures/a09-security-logging-and-alerting-failures.md): a Next.js login handler that logs tokens and raw request bodies, paired with redacted structured logs and security events.
- [A09 React example](../../examples/javascript/react/a09-security-logging-and-alerting-failures/a09-security-logging-and-alerting-failures.md): a console log of a token and a full error object, paired with generic client telemetry and sensitive-field removal.

## Audit checklist

### Unencoded user input in logs (log injection)

- [ ] Are log lines unstructured strings formatted with user input?
- [ ] Can log data be forged by a newline or a fake key=value fragment?

### Sensitive data or credentials in logs

- [ ] Are credentials, tokens, or session IDs written to logs?
- [ ] Does any log call include an `Authorization` header, password, token, or session ID?

### Insufficient logging of authentication events

- [ ] Are failed logins and successful logins logged with a stable event name?
- [ ] Does every login and authentication early return emit a security event?

### Missing security-relevant authorization events

- [ ] Are authorization denials and validation failures logged?
- [ ] Does an error path from a security control emit an event and reach the alert hook?

### Category-wide controls

- [ ] Is there an append-only audit trail for sensitive changes?
- [ ] Is there any alerting rule or hook for security events?

## Grep hints

| Language | Patterns |
|---|---|
| Go | `fmt.Print`, `fmt.Printf`, `log.Print`, `log.Printf`, `slog.`, `slog.WarnContext`, `slog.ErrorContext`, `password`, `token`, `secret`, `r.Header.Get("Authorization")`, `CorrelationID`, `event`, `reason` |
| Python | `print(`, `logging.`, `logger.`, `structlog`, `password`, `token`, `secret`, `Authorization`, `request_id`, `event` |
| PHP | `error_log`, `Log::`, `logger->`, `Monolog`, `password`, `token`, `secret`, `Authorization`, `correlation_id`, `event` |

## Common mistakes

- Logging a failed login at debug level where it is never collected.
- Writing a formatted string with raw input and letting a newline create a fake log line.
- Adding request IDs only to the response and not to the log event.
- Using free-form messages instead of a stable event name and reason that alerts can match.
- Letting an audit table support updates or deletes from the application role.
- Logging an error object that carries a full request or credential.

## CWE coverage

Source: [List of Mapped CWEs](https://top10.owasp.org/2025/A09_2025-Security_Logging_and_Alerting_Failures/#list-of-mapped-cwes), fetched 2026-12-22. 5 CWEs.

| CWE | Title | Status | Rule group | ASVS | File |
|---|---|---|---|---|---|
| CWE-117 | Improper Output Neutralization for Logs | Rule group | Unencoded user input in logs (log injection) | 16.4.1 | [cwe-117](classifications/cwe-117.md) |
| CWE-221 | Information Loss of Omission | Coverage only | - | ASVS not mapped | [cwe-221](classifications/cwe-221.md) |
| CWE-223 | Omission of Security-relevant Information | Rule group | Missing security-relevant authorization events | 16.3.2 | [cwe-223](classifications/cwe-223.md) |
| CWE-532 | Insertion of Sensitive Information into Log File | Rule group | Sensitive data or credentials in logs | 16.2.5 | [cwe-532](classifications/cwe-532.md) |
| CWE-778 | Insufficient Logging | Rule group | Insufficient logging of authentication events | 16.3.1 | [cwe-778](classifications/cwe-778.md) |
