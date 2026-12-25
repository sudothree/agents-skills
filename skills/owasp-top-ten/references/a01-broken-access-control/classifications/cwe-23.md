# CWE-23: Relative Path Traversal

Source: [CWE-23](https://cwe.mitre.org/data/definitions/23.html)
Category: [A01:2025 Broken Access Control](../a01-broken-access-control.md)
ASVS: 5.3.2 (V5.3 File Storage)
Coverage: Variant of CWE-22

## What fails

The file path is built from request input that contains `..` segments, so the resolved path walks up out of the intended directory. The code often strips a leading separator and still accepts a relative path with several parent segments.

## When to classify a finding here

- A request value reaches a path join and a value such as `docs/../../etc/passwd` still resolves outside the root.
- The code blocks absolute paths but does not reject `..` segments or repeated separators.

## Evidence to cite

- The request parameter, the path join, and the file open or serve call, at `file:line`.
- The missing normalization or root containment check on the joined result.

## Fix

- Apply the [CWE-22](cwe-22.md) path traversal fix.
- Reject any value that contains `..` as a path segment or a separator, then join under a fixed root.
- Clean the resolved path and verify it stays inside the root before use.

## Examples

- [Go](../../../examples/go/a01-broken-access-control/classifications/cwe-23.md)
- [Python](../../../examples/python/a01-broken-access-control/classifications/cwe-23.md)
- [Vanilla PHP](../../../examples/php/vanilla/a01-broken-access-control/classifications/cwe-23.md)
- [Laravel](../../../examples/php/laravel/a01-broken-access-control/classifications/cwe-23.md)
- [Symfony](../../../examples/php/symfony/a01-broken-access-control/classifications/cwe-23.md)
- [Node.js](../../../examples/javascript/node/a01-broken-access-control/classifications/cwe-23.md)
- [Next.js](../../../examples/javascript/nextjs/a01-broken-access-control/classifications/cwe-23.md)

