# CWE-83: Improper Neutralization of Script in Attributes in a Web Page

Source: [CWE-83](https://cwe.mitre.org/data/definitions/83.html)
Category: [A05:2025 Injection](../a05-injection.md)
ASVS: 1.2.1 (V1.2 Injection Prevention)
Coverage: Variant of CWE-79

## What fails

Input is placed inside an HTML attribute without attribute-context encoding, or the attribute is an event handler or a URL type that executes script. Quoting alone does not help: a value can break out of the quotes, and `javascript:` or `data:` URLs run without any breakout.

## When to classify a finding here

- Request input lands in an attribute value, especially `href`, `src`, `style`, an `on*` handler, or a data attribute that client script later interprets.
- Input is inserted into a `<script>` block or a URL without JavaScript and URL context encoding.

## Evidence to cite

- The template line and the attribute, at `file:line`.
- The request value that reaches the attribute.

## Fix

- Apply the [CWE-79](cwe-79.md) fix, encoding for the attribute, JavaScript, and URL context rather than the HTML body.
- Allowlist URL schemes such as `https`, `http`, and `mailto`, and never build an `on*` handler from data.

## Examples

- [Go](../../../examples/go/a05-injection/classifications/cwe-83.md)
- [Python](../../../examples/python/a05-injection/classifications/cwe-83.md)
- [Vanilla PHP](../../../examples/php/vanilla/a05-injection/classifications/cwe-83.md)
- [Laravel](../../../examples/php/laravel/a05-injection/classifications/cwe-83.md)
- [Symfony](../../../examples/php/symfony/a05-injection/classifications/cwe-83.md)
- [Node.js](../../../examples/javascript/node/a05-injection/classifications/cwe-83.md)
- [Next.js](../../../examples/javascript/nextjs/a05-injection/classifications/cwe-83.md)
- [React](../../../examples/javascript/react/a05-injection/classifications/cwe-83.md)

