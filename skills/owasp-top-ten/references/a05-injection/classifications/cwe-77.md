# CWE-77: Improper Neutralization of Special Elements used in a Command ('Command Injection')

Source: [CWE-77](https://cwe.mitre.org/data/definitions/77.html)
Category: [A05:2025 Injection](../a05-injection.md)
ASVS: 1.2.5 (V1.2 Injection Prevention)
Coverage: Variant of CWE-78

## What fails

Input reaches a command built for an interpreter without neutralization, so the input adds commands or changes the command the interpreter runs. CWE-78 is the OS shell case. CWE-77 is the same failure for other command interpreters, such as a database utility wrapper, a device API, or a library that takes a command string.

## When to classify a finding here

- A command string for any interpreter, not only an OS shell, is built from request input.
- A library call that takes a single command string receives concatenated input.

## Evidence to cite

- The command construction and the input source, at `file:line`.
- The interpreter that runs the command string.

## Fix

- Apply the [CWE-78](cwe-78.md) command construction fix: run a fixed program with separate arguments and no shell.
- For a non-shell command interpreter, use its command object or builder instead of a string, and allowlist any fixed part that must stay dynamic.

## Examples

- [Go](../../../examples/go/a05-injection/classifications/cwe-77.md)
- [Python](../../../examples/python/a05-injection/classifications/cwe-77.md)
- [Vanilla PHP](../../../examples/php/vanilla/a05-injection/classifications/cwe-77.md)
- [Laravel](../../../examples/php/laravel/a05-injection/classifications/cwe-77.md)
- [Symfony](../../../examples/php/symfony/a05-injection/classifications/cwe-77.md)
- [Node.js](../../../examples/javascript/node/a05-injection/classifications/cwe-77.md)
- [Next.js](../../../examples/javascript/nextjs/a05-injection/classifications/cwe-77.md)

