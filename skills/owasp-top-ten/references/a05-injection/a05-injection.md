# A05:2025 Injection

Source: [OWASP Top 10:2025 Injection](https://top10.owasp.org/2025/A05_2025-Injection/)

Mapped CWEs: [List of Mapped CWEs](https://top10.owasp.org/2025/A05_2025-Injection/#list-of-mapped-cwes) on this page.

## Overview

Injection lets untrusted input reach an interpreter and be executed as part of a command or query. The page covers SQL injection as the most prominent case, with cross-site scripting high in frequency and SQL injection high in impact, plus NoSQL, OS command, ORM, LDAP, expression language, and other interpreter injections. Detection needs source review together with testing, fuzzing, SAST, DAST, and IAST.

The page's prevention guidance:

- Keep data separate from commands and queries.
- Prefer a safe API, parameterized queries, or an ORM; stored procedures can still concatenate queries and be unsafe.
- Use positive server-side input validation.
- Escape residual dynamic values with the syntax of the target interpreter.
- Treat table names, column names, and other structure as non-escapable; never build them from user input.

An attacker can change an id parameter to `' OR '1'='1` and return every account, or inject a second command through a hostname passed to an OS command.

## What fails

Untrusted data changes the structure of a query, command, template, or document. SQL injection dominates, and cross-site scripting, command injection, LDAP, XPath, and log injection follow the same shape: data is interpreted as code. Input validation alone does not prevent it, and stored procedures can still be vulnerable when they build statements dynamically.

## When to apply

- Writing or changing any SQL or NoSQL query.
- Running a subprocess, shell command, or external tool.
- Rendering HTML, templates, Markdown, or structured documents for a browser.
- Building dynamic table or column names, sort clauses, or filters.
- Writing log messages or metrics labels that include user input.

## Classification

| Rule group | Primary CWE | Secondary CWEs | ASVS | Notes |
|---|---|---|---|---|
| SQL or NoSQL injection in a query | [CWE-89](classifications/cwe-89.md) | - | 1.2.4 | Page cites legacy V5 Input Validation and Encoding label; ASVS 5.0.0 places injection prevention in V1.2. |
| OS command injection | [CWE-78](classifications/cwe-78.md) | - | 1.2.5 | Page cites legacy V5 label; ASVS 5.0.0 requirement is V1.2.5. |
| Cross-site scripting through HTML output | [CWE-79](classifications/cwe-79.md) | - | 1.2.1 | Page cites legacy V5 label; output encoding is V1.2.1. |
| Template or expression language injection | [CWE-917](classifications/cwe-917.md) | - | 1.3.7 | Page cites legacy V5 label; template injection is V1.3.7. |
| LDAP query injection | [CWE-90](classifications/cwe-90.md) | - | 1.2.6 | Page cites legacy V5 label; LDAP injection is V1.2.6. |

CWE IDs come from [List of Mapped CWEs](https://top10.owasp.org/2025/A05_2025-Injection/#list-of-mapped-cwes) on the OWASP page. ASVS IDs refer to OWASP ASVS 5.0.0 and replace the page's legacy V5 Input Validation and Encoding label.

Rules under `Category-wide controls` have no mapped CWE in this table. In Audit mode, report them with `CWE not mapped` and `ASVS not mapped` and state why. Never invent a CWE or ASVS ID.

## Principles

- Keep data separate from commands and queries. Use parameter binding as the default.
- Never let user input choose table names, column names, sort direction, or query fragments. Map those through a fixed allowlist.
- For OS commands, pass an argument array to a fixed program. Do not route through a shell.
- For HTML, use an auto-escaping template and escape for the exact output context.
- Do not build a template from user input.
- Treat input validation as a secondary control. Do not rely on it as the primary defense.
- Encode user data before writing it to logs or monitor labels.

## Rules

### SQL or NoSQL injection in a query

- Keep data separate from commands and queries. Use a safe API with parameter binding.
- Prefer a query builder or ORM that binds parameters. Do not interpolate values with string formatting or concatenation.
- Never let user input choose table names, column names, sort direction, or SQL fragments. Map those through a fixed allowlist.
- Stored procedures are not a safe harbor if they concatenate or use dynamic execution.

### OS command injection

- For OS commands, pass arguments to a fixed program without a shell.
- Never pass request input through a shell string.

### Cross-site scripting through HTML output

- For HTML, use an auto-escaping template and let it escape context.
- Only allow a raw HTML type for values that were sanitized or authored by the server.
- Never wrap request input in a raw HTML helper.

### Template or expression language injection

- Keep template source static. Do not build a template from user input.
- Pass user values as data to the template, not as template syntax.

### LDAP query injection

- Build LDAP and XPath filters with the library filter builder or a precompiled query.
- Never concatenate request input into a filter string.

### Category-wide controls

- Treat input validation as a secondary control. Do not rely on it as the primary defense.
- For the rare case where separation is impossible, escape with the interpreter's own syntax and keep the dynamic part minimal.
- Encode user data before writing it to logs or monitor labels.

## During coding checklist

- [ ] Does every user value reach a query through a placeholder or bound argument?
- [ ] Are identifiers and sort columns selected from a static allowlist?
- [ ] Are subprocesses invoked without a shell, with argument arrays?
- [ ] Is user data rendered through an auto-escaping template or escaped for its exact context?
- [ ] Is a negative test added for a quote, comment, or separator in input?

## Language notes

### Go

- Use `database/sql` placeholders or a query builder that binds parameters. Do not use `fmt.Sprintf` or string concatenation for values.
- Use `exec.CommandContext` with an argv slice. Do not use `sh -c` or `bash -c`.
- Use `html/template` for HTML. Do not use `text/template` for HTML.
- Allow `template.HTML`, `template.JS`, `template.URL`, or `template.CSS` only for server-authored values.
- Use `ldap.EscapeFilter` or a filter builder for LDAP input.

### Python

- Use `psycopg` `%s` placeholders. Do not use f-strings or string concatenation for SQL values.
- Use `subprocess.run([...], shell=False)` with an argument list.
- Use Jinja2 autoescape and `render_template` with a static template. Do not pass user input to `render_template_string`.
- Use `markupsafe.escape` for HTML contexts, and avoid the `|safe` filter on request data.
- Use the `ldap3` filter builder instead of string concatenation.

### PHP

- Use PDO prepared statements with `?` or named placeholders. Do not concatenate request values into SQL.
- Use `proc_open` with an argument array. Avoid `exec`, `shell_exec`, `system`, and `passthru` with request input.
- Use `htmlspecialchars($value, ENT_QUOTES, 'UTF-8')` for HTML contexts.
- Twig autoescapes by default; avoid `|raw` on request data. Blade escapes `{{ }}`; avoid `{!! !!}` on request data.
- Use `ldap_escape` with the correct filter flags. Do not use `eval` on request input.

### JavaScript

- Node.js and Next.js use parameterized SQL through `pg` placeholders, `execFile` or `spawn` with argv arrays, and never `eval` or `new Function` on request data.
- React escapes JSX text by default; do not pass user data to `dangerouslySetInnerHTML` or assign it to `innerHTML`.
- Validate URLs before using them in `href` or `src`; allow only expected schemes and hosts.
- Next.js route handlers and server actions are public entry points; validate and authorize input there.

## Go example

[A05 Go example](../../examples/go/a05-injection/a05-injection.md): concatenated SQL and a shell wrapper, paired with bound parameters, direct argv, and `html/template`.

## Python example

[A05 Python example](../../examples/python/a05-injection/a05-injection.md): concatenated SQL, a shell string, and a template built from user input, paired with bound parameters, argv execution, and a static Jinja2 template.

## PHP examples

- [A05 Vanilla PHP example](../../examples/php/vanilla/a05-injection/a05-injection.md): concatenated SQL, a shell command string, and raw HTML output, paired with bound parameters, `proc_open` argv execution, and `htmlspecialchars` escaping.
- [A05 Laravel example](../../examples/php/laravel/a05-injection/a05-injection.md): concatenated SQL, a shell command string, and raw HTML output, paired with bound parameters, `Process` argv execution, and escaped Blade output.
- [A05 Symfony example](../../examples/php/symfony/a05-injection/a05-injection.md): concatenated SQL, a shell command string, and raw HTML output, paired with bound parameters, `Process` argv execution, and escaped Twig output.

## JavaScript examples

- [A05 Node.js example](../../examples/javascript/node/a05-injection/a05-injection.md): concatenated SQL, a shell string, and `eval`, paired with bound placeholders, `execFile` argv, and safe output.
- [A05 Next.js example](../../examples/javascript/nextjs/a05-injection/a05-injection.md): concatenated SQL, shell interpolation, and raw HTML in Next.js, paired with placeholders, argv execution, and JSX escaping.
- [A05 React example](../../examples/javascript/react/a05-injection/a05-injection.md): `dangerouslySetInnerHTML`, `innerHTML`, and `javascript:` links, paired with JSX text and URL allowlists.

## Audit checklist

### SQL or NoSQL injection in a query

- [ ] Does any SQL query concatenate, format, or interpolate input?
- [ ] Are table, column, or order-by values taken directly from a request?

### OS command injection

- [ ] Does any command runner pass a shell string built from input?
- [ ] Does any shell invocation receive request input?

### Cross-site scripting through HTML output

- [ ] Is a raw HTML type or raw template output used on request input?
- [ ] Is the output escaped for its exact HTML, attribute, JavaScript, or URL context?

### Template or expression language injection

- [ ] Is a template built from user input instead of a static template source?
- [ ] Does any expression language receive request input as code?

### LDAP query injection

- [ ] Are LDAP or XPath filters built with a filter builder instead of concatenated request input?

### Category-wide controls

- [ ] Is user input formatted into log lines without encoding?

## Grep hints

| Language | Patterns |
|---|---|
| Go | `fmt.Sprintf(.*SELECT`, `fmt.Sprintf(.*WHERE`, `Query(string`, `Exec(string`, `exec.Command(`, `exec.CommandContext(`, `sh -c`, `template.HTML(`, `text/template`, `html/template`, `ORDER BY`, `ldap.EscapeFilter` |
| Python | `execute(`, `f"SELECT`, `subprocess.run`, `shell=True`, `render_template_string`, `Markup`, `|safe`, `ldap3` |
| PHP | `query(`, `exec(`, `shell_exec`, `system(`, `proc_open`, `{!!`, `|raw`, `eval(`, `ldap_escape` |

## Common mistakes

- Escaping quotes manually instead of binding parameters.
- Using a placeholder for values but concatenating the `ORDER BY` column.
- Passing `userInput` as one string to a shell.
- Assuming an ORM makes raw fragments safe.
- Rendering user input in an auto-escaping template through a raw HTML helper to fix escaping surprises.
- Relying on a WAF or client-side validation.

## CWE coverage

Source: [List of Mapped CWEs](https://top10.owasp.org/2025/A05_2025-Injection/#list-of-mapped-cwes), fetched 2026-12-22. 37 CWEs.

| CWE | Title | Status | Rule group | ASVS | File |
|---|---|---|---|---|---|
| CWE-20 | Improper Input Validation | Coverage only | - | ASVS not mapped | [cwe-20](classifications/cwe-20.md) |
| CWE-74 | Improper Neutralization of Special Elements in Output Used by a Downstream Component ('Injection') | Coverage only | - | ASVS not mapped | [cwe-74](classifications/cwe-74.md) |
| CWE-76 | Improper Neutralization of Equivalent Special Elements | Coverage only | - | ASVS not mapped | [cwe-76](classifications/cwe-76.md) |
| CWE-77 | Improper Neutralization of Special Elements used in a Command ('Command Injection') | Variant | OS command injection | 1.2.5 | [cwe-77](classifications/cwe-77.md) |
| CWE-78 | Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection') | Rule group | OS command injection | 1.2.5 | [cwe-78](classifications/cwe-78.md) |
| CWE-79 | Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting') | Rule group | Cross-site scripting through HTML output | 1.2.1 | [cwe-79](classifications/cwe-79.md) |
| CWE-80 | Improper Neutralization of Script-Related HTML Tags in a Web Page (Basic XSS) | Variant | Cross-site scripting through HTML output | 1.2.1 | [cwe-80](classifications/cwe-80.md) |
| CWE-83 | Improper Neutralization of Script in Attributes in a Web Page | Variant | Cross-site scripting through HTML output | 1.2.1 | [cwe-83](classifications/cwe-83.md) |
| CWE-86 | Improper Neutralization of Invalid Characters in Identifiers in Web Pages | Variant | Cross-site scripting through HTML output | 1.2.1 | [cwe-86](classifications/cwe-86.md) |
| CWE-88 | Improper Neutralization of Argument Delimiters in a Command ('Argument Injection') | Variant | OS command injection | 1.2.5 | [cwe-88](classifications/cwe-88.md) |
| CWE-89 | Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') | Rule group | SQL or NoSQL injection in a query | 1.2.4 | [cwe-89](classifications/cwe-89.md) |
| CWE-90 | Improper Neutralization of Special Elements used in an LDAP Query ('LDAP Injection') | Rule group | LDAP query injection | 1.2.6 | [cwe-90](classifications/cwe-90.md) |
| CWE-91 | XML Injection (aka Blind XPath Injection) | Coverage only | - | ASVS not mapped | [cwe-91](classifications/cwe-91.md) |
| CWE-93 | Improper Neutralization of CRLF Sequences ('CRLF Injection') | Coverage only | - | ASVS not mapped | [cwe-93](classifications/cwe-93.md) |
| CWE-94 | Improper Control of Generation of Code ('Code Injection') | Variant | Template or expression language injection | 1.3.7 | [cwe-94](classifications/cwe-94.md) |
| CWE-95 | Improper Neutralization of Directives in Dynamically Evaluated Code ('Eval Injection') | Variant | Template or expression language injection | 1.3.7 | [cwe-95](classifications/cwe-95.md) |
| CWE-96 | Improper Neutralization of Directives in Statically Saved Code ('Static Code Injection') | Coverage only | - | ASVS not mapped | [cwe-96](classifications/cwe-96.md) |
| CWE-97 | Improper Neutralization of Server-Side Includes (SSI) Within a Web Page | Coverage only | - | ASVS not mapped | [cwe-97](classifications/cwe-97.md) |
| CWE-98 | Improper Control of Filename for Include/Require Statement in PHP Program ('PHP Remote File Inclusion') | Coverage only | - | ASVS not mapped | [cwe-98](classifications/cwe-98.md) |
| CWE-99 | Improper Control of Resource Identifiers ('Resource Injection') | Coverage only | - | ASVS not mapped | [cwe-99](classifications/cwe-99.md) |
| CWE-103 | Struts: Incomplete validate() Method Definition | Coverage only | - | ASVS not mapped | [cwe-103](classifications/cwe-103.md) |
| CWE-104 | Struts: Form Bean Does Not Extend Validation Class | Coverage only | - | ASVS not mapped | [cwe-104](classifications/cwe-104.md) |
| CWE-112 | Missing XML Validation | Coverage only | - | ASVS not mapped | [cwe-112](classifications/cwe-112.md) |
| CWE-113 | Improper Neutralization of CRLF Sequences in HTTP Headers ('HTTP Response Splitting') | Coverage only | - | ASVS not mapped | [cwe-113](classifications/cwe-113.md) |
| CWE-114 | Process Control | Coverage only | - | ASVS not mapped | [cwe-114](classifications/cwe-114.md) |
| CWE-115 | Misinterpretation of Output | Coverage only | - | ASVS not mapped | [cwe-115](classifications/cwe-115.md) |
| CWE-116 | Improper Encoding or Escaping of Output | Variant | Cross-site scripting through HTML output | 1.2.1 | [cwe-116](classifications/cwe-116.md) |
| CWE-129 | Improper Validation of Array Index | Coverage only | - | ASVS not mapped | [cwe-129](classifications/cwe-129.md) |
| CWE-159 | Improper Handling of Invalid Use of Special Elements | Coverage only | - | ASVS not mapped | [cwe-159](classifications/cwe-159.md) |
| CWE-470 | Use of Externally-Controlled Input to Select Classes or Code ('Unsafe Reflection') | Coverage only | - | ASVS not mapped | [cwe-470](classifications/cwe-470.md) |
| CWE-493 | Critical Public Variable Without Final Modifier | Coverage only | - | ASVS not mapped | [cwe-493](classifications/cwe-493.md) |
| CWE-500 | Public Static Field Not Marked Final | Coverage only | - | ASVS not mapped | [cwe-500](classifications/cwe-500.md) |
| CWE-564 | SQL Injection: Hibernate | Variant | SQL or NoSQL injection in a query | 1.2.4 | [cwe-564](classifications/cwe-564.md) |
| CWE-610 | Externally Controlled Reference to a Resource in Another Sphere | Coverage only | - | ASVS not mapped | [cwe-610](classifications/cwe-610.md) |
| CWE-643 | Improper Neutralization of Data within XPath Expressions ('XPath Injection') | Coverage only | - | ASVS not mapped | [cwe-643](classifications/cwe-643.md) |
| CWE-644 | Improper Neutralization of HTTP Headers for Scripting Syntax | Variant | Cross-site scripting through HTML output | 1.2.1 | [cwe-644](classifications/cwe-644.md) |
| CWE-917 | Improper Neutralization of Special Elements used in an Expression Language Statement ('Expression Language Injection') | Rule group | Template or expression language injection | 1.3.7 | [cwe-917](classifications/cwe-917.md) |
