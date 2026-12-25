# CWE-88: Improper Neutralization of Argument Delimiters in a Command ('Argument Injection')

Source: [CWE-88](https://cwe.mitre.org/data/definitions/88.html)
Category: [A05:2025 Injection](../a05-injection.md)
ASVS: 1.2.5 (V1.2 Injection Prevention)
Coverage: Variant of CWE-78

## What fails

Input becomes an argument that the target program reads as an option, because it starts with `-` or `--`, or contains a delimiter that splits the argument list. No shell is required: with an argv array in place, the program itself interprets the value as a flag and changes its behaviour.

## When to classify a finding here

- Request input is passed as an argument to a program that accepts options and the value is not checked for a leading dash.
- A hostname, URL, filename, or revision from input is passed to a tool such as a fetcher, a converter, or a version control client.

## Evidence to cite

- The argument construction and the program's option parsing, at `file:line`.
- The request value that becomes the argument.

## Fix

- Apply the [CWE-78](cwe-78.md) argv fix, then add the argument-level control: reject or strip a leading dash, and use `--` to end options where the program supports it.
- Allowlist the accepted value shape for each argument that comes from input.

## Examples

- [Go](../../../examples/go/a05-injection/classifications/cwe-88.md)
- [Python](../../../examples/python/a05-injection/classifications/cwe-88.md)
- [Vanilla PHP](../../../examples/php/vanilla/a05-injection/classifications/cwe-88.md)
- [Laravel](../../../examples/php/laravel/a05-injection/classifications/cwe-88.md)
- [Symfony](../../../examples/php/symfony/a05-injection/classifications/cwe-88.md)
- [Node.js](../../../examples/javascript/node/a05-injection/classifications/cwe-88.md)
- [Next.js](../../../examples/javascript/nextjs/a05-injection/classifications/cwe-88.md)

