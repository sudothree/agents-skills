# CWE-59: Improper Link Resolution Before File Access ('Link Following')

Source: [CWE-59](https://cwe.mitre.org/data/definitions/59.html)
Category: [A01:2025 Broken Access Control](../a01-broken-access-control.md)
ASVS: 5.3.2 (V5.3 File Storage)
Coverage: Variant of CWE-22

## What fails

The application checks or opens a path that another party can replace with a link. The permission check runs on the link while the read or write lands on the target, or the path is swapped between the check and the use.

## When to classify a finding here

- A privileged operation acts on a path inside a directory other users can write.
- The code checks access with `stat`, then opens the path by name in a second call.
- A link is followed during archive extraction, cleanup, or a copy.

## Evidence to cite

- The check call and the later open call on the same path, at `file:line`.
- The missing `lstat`, `O_NOFOLLOW`, or descriptor-based check.

## Fix

- Apply the [CWE-22](cwe-22.md) path traversal fix.
- Reject links with `lstat` and `O_NOFOLLOW`, then act on the opened descriptor rather than the name.
- Keep the directory non-writable by other users so a link cannot replace the file.

## Examples

- [Go](../../../examples/go/a01-broken-access-control/classifications/cwe-59.md)
- [Python](../../../examples/python/a01-broken-access-control/classifications/cwe-59.md)
- [Vanilla PHP](../../../examples/php/vanilla/a01-broken-access-control/classifications/cwe-59.md)
- [Laravel](../../../examples/php/laravel/a01-broken-access-control/classifications/cwe-59.md)
- [Symfony](../../../examples/php/symfony/a01-broken-access-control/classifications/cwe-59.md)
- [Node.js](../../../examples/javascript/node/a01-broken-access-control/classifications/cwe-59.md)
- [Next.js](../../../examples/javascript/nextjs/a01-broken-access-control/classifications/cwe-59.md)

