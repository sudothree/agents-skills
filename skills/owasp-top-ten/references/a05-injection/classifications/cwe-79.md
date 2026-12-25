# CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')

Source: [CWE-79](https://cwe.mitre.org/data/definitions/79.html)
Category: [A05:2025 Injection](../a05-injection.md)
ASVS: 1.2.1 (V1.2 Injection Prevention)

## What fails

The application puts user-controllable input into a web page without neutralizing it for the output context. Browsers can interpret the input as HTML or script, enabling cross-site scripting.

## When to classify a finding here

- A template renders request input without contextual escaping, or the code marks it as trusted HTML.
- User input is written into an HTML attribute, script block, URL, or CSS without context-specific encoding.

## Evidence to cite

- The template or response write and the user value, at `file:line`.
- Any `template.HTML`, `template.JS`, `template.URL`, or raw string output applied to request input.

## Fix

- Render with `html/template` or an equivalent context-aware encoder and pass untrusted values as data.
- Sanitize HTML only when rich text is required, using a vetted sanitizer, and never cast request input to `template.HTML`.

## Examples

- [Go](../../../examples/go/a05-injection/classifications/cwe-79.md)
- [Python](../../../examples/python/a05-injection/classifications/cwe-79.md)
- [Vanilla PHP](../../../examples/php/vanilla/a05-injection/classifications/cwe-79.md)
- [Laravel](../../../examples/php/laravel/a05-injection/classifications/cwe-79.md)
- [Symfony](../../../examples/php/symfony/a05-injection/classifications/cwe-79.md)
- [Node.js](../../../examples/javascript/node/a05-injection/classifications/cwe-79.md)
- [Next.js](../../../examples/javascript/nextjs/a05-injection/classifications/cwe-79.md)
- [React](../../../examples/javascript/react/a05-injection/classifications/cwe-79.md)

