# CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')

Source: [CWE-89](https://cwe.mitre.org/data/definitions/89.html)
Category: [A05:2025 Injection](../a05-injection.md)
ASVS: 1.2.4 (V1.2 Injection Prevention)

## What fails

The application constructs all or part of an SQL command from externally influenced input without neutralizing special elements. Quotes, comments, and clauses in the input change the query structure and can expose or modify data.

## When to classify a finding here

- A query, stored procedure, or ORM fragment concatenates or formats request input.
- A value reaches the database without placeholder binding, while identifiers or clauses come from input.

## Evidence to cite

- The query construction and request source, at `file:line`.
- The concatenation or formatting call, with the affected SQL.

## Fix

- Use parameter placeholders for every value and a fixed allowlist for table names, column names, sort direction, and clauses.
- For dynamic values in stored procedures, bind parameters instead of concatenating or using dynamic SQL.

## Examples

- [Go](../../../examples/go/a05-injection/classifications/cwe-89.md)
- [Python](../../../examples/python/a05-injection/classifications/cwe-89.md)
- [Vanilla PHP](../../../examples/php/vanilla/a05-injection/classifications/cwe-89.md)
- [Laravel](../../../examples/php/laravel/a05-injection/classifications/cwe-89.md)
- [Symfony](../../../examples/php/symfony/a05-injection/classifications/cwe-89.md)
- [Node.js](../../../examples/javascript/node/a05-injection/classifications/cwe-89.md)
- [Next.js](../../../examples/javascript/nextjs/a05-injection/classifications/cwe-89.md)

