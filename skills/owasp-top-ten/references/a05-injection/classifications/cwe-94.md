# CWE-94: Improper Control of Generation of Code ('Code Injection')

Source: [CWE-94](https://cwe.mitre.org/data/definitions/94.html)
Category: [A05:2025 Injection](../a05-injection.md)
ASVS: 1.3.7 (V1.3 Sanitization)
Coverage: Variant of CWE-917

## What fails

The product builds code from externally influenced input and executes it, so the input becomes program text. The interpreter may be a language evaluation primitive, a template engine, or a dynamic query facility. The input is not data to the program, it is part of the program.

## When to classify a finding here

- Request input is concatenated into source that is then evaluated, compiled, or executed.
- A template, plugin hook, or expression string is assembled from request data and handed to a runtime.
- A generator writes request data into a script that the application later runs.

## Evidence to cite

- The construction and the evaluation or execution call, at `file:line`.
- The request value that becomes code.

## Fix

- Apply the [CWE-917](cwe-917.md) safe evaluation fix: keep the code or template source static and pass input as data.
- Remove dynamic evaluation, or replace it with a fixed dispatch table keyed by an allowlisted value.

## Examples

- [Go](../../../examples/go/a05-injection/classifications/cwe-94.md)
- [Python](../../../examples/python/a05-injection/classifications/cwe-94.md)
- [Vanilla PHP](../../../examples/php/vanilla/a05-injection/classifications/cwe-94.md)
- [Laravel](../../../examples/php/laravel/a05-injection/classifications/cwe-94.md)
- [Symfony](../../../examples/php/symfony/a05-injection/classifications/cwe-94.md)
- [Node.js](../../../examples/javascript/node/a05-injection/classifications/cwe-94.md)
- [Next.js](../../../examples/javascript/nextjs/a05-injection/classifications/cwe-94.md)
- [React](../../../examples/javascript/react/a05-injection/classifications/cwe-94.md)

