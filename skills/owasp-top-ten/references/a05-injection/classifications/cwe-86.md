# CWE-86: Improper Neutralization of Invalid Characters in Identifiers in Web Pages

Source: [CWE-86](https://cwe.mitre.org/data/definitions/86.html)
Category: [A05:2025 Injection](../a05-injection.md)
ASVS: 1.2.1 (V1.2 Injection Prevention)
Coverage: Variant of CWE-79

## What fails

Input used as an HTML identifier, such as an element `id`, `name`, or class, or placed in a document that allows identifier escapes, contains characters the browser normalizes or interprets. Markup that looked inert becomes executable because the identifier carries the script.

## When to classify a finding here

- Request input becomes an element `id`, `name`, or selector value written into markup.
- A content filter relies on identifier or tag-name checks instead of encoding, and an invalid character in the identifier changes how the markup is parsed.

## Evidence to cite

- The insertion site and the characters the value may contain, at `file:line`.

## Fix

- Apply the [CWE-79](cwe-79.md) output encoding fix.
- Generate identifiers on the server from a fixed pattern, and reject input characters outside that pattern.

## Examples

- [Go](../../../examples/go/a05-injection/classifications/cwe-86.md)
- [Python](../../../examples/python/a05-injection/classifications/cwe-86.md)
- [Vanilla PHP](../../../examples/php/vanilla/a05-injection/classifications/cwe-86.md)
- [Laravel](../../../examples/php/laravel/a05-injection/classifications/cwe-86.md)
- [Symfony](../../../examples/php/symfony/a05-injection/classifications/cwe-86.md)
- [Node.js](../../../examples/javascript/node/a05-injection/classifications/cwe-86.md)
- [Next.js](../../../examples/javascript/nextjs/a05-injection/classifications/cwe-86.md)
- [React](../../../examples/javascript/react/a05-injection/classifications/cwe-86.md)

