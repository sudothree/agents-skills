# CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')

Source: [CWE-78](https://cwe.mitre.org/data/definitions/78.html)
Category: [A05:2025 Injection](../a05-injection.md)
ASVS: 1.2.5 (V1.2 Injection Prevention)

## What fails

The application constructs all or part of an OS command from externally influenced input without neutralizing special elements. Shell metacharacters in the input can add arguments or run a second command.

## When to classify a finding here

- Request input appears in a command string passed to a shell.
- A subprocess is launched through `sh -c`, `bash -c`, or a single string command instead of an argv slice.

## Evidence to cite

- The `exec.Command`, shell invocation, and input source, at `file:line`.

## Fix

- Run a fixed executable with separate arguments through `exec.CommandContext`; never route request input through a shell.
- Validate arguments against an allowlist where the program allows it, and bound execution time with a context.

## Examples

- [Go](../../../examples/go/a05-injection/classifications/cwe-78.md)
- [Python](../../../examples/python/a05-injection/classifications/cwe-78.md)
- [Vanilla PHP](../../../examples/php/vanilla/a05-injection/classifications/cwe-78.md)
- [Laravel](../../../examples/php/laravel/a05-injection/classifications/cwe-78.md)
- [Symfony](../../../examples/php/symfony/a05-injection/classifications/cwe-78.md)
- [Node.js](../../../examples/javascript/node/a05-injection/classifications/cwe-78.md)
- [Next.js](../../../examples/javascript/nextjs/a05-injection/classifications/cwe-78.md)

