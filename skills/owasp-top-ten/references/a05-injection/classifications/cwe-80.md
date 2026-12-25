# CWE-80: Improper Neutralization of Script-Related HTML Tags in a Web Page (Basic XSS)

Source: [CWE-80](https://cwe.mitre.org/data/definitions/80.html)
Category: [A05:2025 Injection](../a05-injection.md)
ASVS: 1.2.1 (V1.2 Injection Prevention)
Coverage: Variant of CWE-79

## What fails

Input is written into an HTML body without neutralizing the tags and attributes that carry script, such as `<script>`, an event handler, or an `iframe` with a script URL. This is the basic reflected subset of CWE-79: the tag itself is enough, no attribute context is needed.

## When to classify a finding here

- A response writes request input into an HTML body with no escaping.
- A sanitizer strips some tags but keeps script-bearing attributes or unknown elements.

## Evidence to cite

- The write site and the input, at `file:line`.
- The tag or attribute that the input can introduce.

## Fix

- Apply the [CWE-79](cwe-79.md) contextual output encoding fix.
- Do not hand-write tag filters. Where rich text is required, use a maintained sanitizer with an explicit allowlist.

## Examples

- [Go](../../../examples/go/a05-injection/classifications/cwe-80.md)
- [Python](../../../examples/python/a05-injection/classifications/cwe-80.md)
- [Vanilla PHP](../../../examples/php/vanilla/a05-injection/classifications/cwe-80.md)
- [Laravel](../../../examples/php/laravel/a05-injection/classifications/cwe-80.md)
- [Symfony](../../../examples/php/symfony/a05-injection/classifications/cwe-80.md)
- [Node.js](../../../examples/javascript/node/a05-injection/classifications/cwe-80.md)
- [Next.js](../../../examples/javascript/nextjs/a05-injection/classifications/cwe-80.md)
- [React](../../../examples/javascript/react/a05-injection/classifications/cwe-80.md)

