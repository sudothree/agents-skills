# CWE-90: Improper Neutralization of Special Elements used in an LDAP Query ('LDAP Injection')

Source: [CWE-90](https://cwe.mitre.org/data/definitions/90.html)
Category: [A05:2025 Injection](../a05-injection.md)
ASVS: 1.2.6 (V1.2 Injection Prevention)

## What fails

The application constructs all or part of an LDAP query from externally influenced input without neutralizing special elements. Filter metacharacters in the input can change the filter and return directory entries the caller should not see.

## When to classify a finding here

- An LDAP search filter is built by concatenating request input.
- The input contains filter characters such as parentheses, `*`, backslash, or null bytes without escaping.

## Evidence to cite

- The LDAP search call and filter construction, at `file:line`.

## Fix

- Build the filter with the library's filter escaping or filter builder, and use a fixed base DN.
- Validate input against an allowlist, and log or reject malformed filter input.

## Examples

- [Go](../../../examples/go/a05-injection/classifications/cwe-90.md)
- [Python](../../../examples/python/a05-injection/classifications/cwe-90.md)
- [Vanilla PHP](../../../examples/php/vanilla/a05-injection/classifications/cwe-90.md)
- [Laravel](../../../examples/php/laravel/a05-injection/classifications/cwe-90.md)
- [Symfony](../../../examples/php/symfony/a05-injection/classifications/cwe-90.md)
- [Node.js](../../../examples/javascript/node/a05-injection/classifications/cwe-90.md)
- [Next.js](../../../examples/javascript/nextjs/a05-injection/classifications/cwe-90.md)

