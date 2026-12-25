# CWE-36: Absolute Path Traversal

Source: [CWE-36](https://cwe.mitre.org/data/definitions/36.html)
Category: [A01:2025 Broken Access Control](../a01-broken-access-control.md)
ASVS: 5.3.2 (V5.3 File Storage)
Coverage: Variant of CWE-22

## What fails

The request value is used as an absolute path, so the join with the intended root is discarded. On Windows the same happens with a drive-letter path, a UNC path, or a device path such as `\\?\C:\`.

## When to classify a finding here

- A request value reaches a file call and `/`, a drive letter, or a UNC prefix resolves to an arbitrary location.
- The code joins a request value to a root without rejecting absolute input first.

## Evidence to cite

- The request parameter and the file call that receives the absolute value, at `file:line`.

## Fix

- Apply the [CWE-22](cwe-22.md) path traversal fix.
- Reject absolute paths, drive letters, and UNC prefixes before joining.
- After joining, resolve the path and confirm the root prefix, then open only that result.

## Examples

- [Go](../../../examples/go/a01-broken-access-control/classifications/cwe-36.md)
- [Python](../../../examples/python/a01-broken-access-control/classifications/cwe-36.md)
- [Vanilla PHP](../../../examples/php/vanilla/a01-broken-access-control/classifications/cwe-36.md)
- [Laravel](../../../examples/php/laravel/a01-broken-access-control/classifications/cwe-36.md)
- [Symfony](../../../examples/php/symfony/a01-broken-access-control/classifications/cwe-36.md)
- [Node.js](../../../examples/javascript/node/a01-broken-access-control/classifications/cwe-36.md)
- [Next.js](../../../examples/javascript/nextjs/a01-broken-access-control/classifications/cwe-36.md)

