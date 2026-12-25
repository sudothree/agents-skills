# CWE-95: Improper Neutralization of Directives in Dynamically Evaluated Code ('Eval Injection')

Source: [CWE-95](https://cwe.mitre.org/data/definitions/95.html)
Category: [A05:2025 Injection](../a05-injection.md)
ASVS: 1.3.7 (V1.3 Sanitization)
Coverage: Variant of CWE-917

## What fails

Input reaches a dynamic evaluation primitive, such as `eval`, `exec`, `Function`, an expression `assert`, or a template filter that evaluates a string, so directives inside the input run as code in the application's context.

## When to classify a finding here

- A call to `eval` or an equivalent, or a deserializer that evaluates its payload, receives request input.
- A template, rule engine, or query language exposes an evaluation helper to values that come from the request.

## Evidence to cite

- The evaluation call and the tainted argument, at `file:line`.

## Fix

- Apply the [CWE-917](cwe-917.md) fix: never pass request data to an evaluation primitive.
- Parse the specific format with a real parser, such as JSON, a formula grammar, or a fixed expression set, instead of evaluating a string.

## Examples

- [Go](../../../examples/go/a05-injection/classifications/cwe-95.md)
- [Python](../../../examples/python/a05-injection/classifications/cwe-95.md)
- [Vanilla PHP](../../../examples/php/vanilla/a05-injection/classifications/cwe-95.md)
- [Laravel](../../../examples/php/laravel/a05-injection/classifications/cwe-95.md)
- [Symfony](../../../examples/php/symfony/a05-injection/classifications/cwe-95.md)
- [Node.js](../../../examples/javascript/node/a05-injection/classifications/cwe-95.md)
- [Next.js](../../../examples/javascript/nextjs/a05-injection/classifications/cwe-95.md)
- [React](../../../examples/javascript/react/a05-injection/classifications/cwe-95.md)

