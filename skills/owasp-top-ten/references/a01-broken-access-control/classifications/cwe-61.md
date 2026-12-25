# CWE-61: UNIX Symbolic Link (Symlink) Following

Source: [CWE-61](https://cwe.mitre.org/data/definitions/61.html)
Category: [A01:2025 Broken Access Control](../a01-broken-access-control.md)
ASVS: 5.3.2 (V5.3 File Storage)
Coverage: Variant of CWE-22

## What fails

A symbolic link placed in a writable directory redirects a privileged read or write to a file the attacker chooses. The process runs with more privilege than the account that created the link.

## When to classify a finding here

- A service running as root or another privileged user opens a path under a directory a lower-privileged user can write.
- A temporary file or upload directory is shared between accounts and the code follows links in it.

## Evidence to cite

- The open, write, or delete call and the directory permissions, at `file:line`.
- The missing `O_NOFOLLOW` or `lstat` check before the call.

## Fix

- Apply the [CWE-22](cwe-22.md) path traversal fix.
- Open with `O_NOFOLLOW`, check the descriptor with `fstat`, and refuse non-regular files.
- Give each account a private directory for its temporary and upload files.

## Examples

- [Go](../../../examples/go/a01-broken-access-control/classifications/cwe-61.md)
- [Python](../../../examples/python/a01-broken-access-control/classifications/cwe-61.md)
- [Vanilla PHP](../../../examples/php/vanilla/a01-broken-access-control/classifications/cwe-61.md)
- [Laravel](../../../examples/php/laravel/a01-broken-access-control/classifications/cwe-61.md)
- [Symfony](../../../examples/php/symfony/a01-broken-access-control/classifications/cwe-61.md)
- [Node.js](../../../examples/javascript/node/a01-broken-access-control/classifications/cwe-61.md)
- [Next.js](../../../examples/javascript/nextjs/a01-broken-access-control/classifications/cwe-61.md)

