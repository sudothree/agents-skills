# CWE-65: Windows Hard Link

Source: [CWE-65](https://cwe.mitre.org/data/definitions/65.html)
Category: [A01:2025 Broken Access Control](../a01-broken-access-control.md)
ASVS: 5.3.2 (V5.3 File Storage)
Coverage: Variant of CWE-22

## What fails

A hard link created by another user points at a protected file, and the privileged process opens the link and reads or overwrites the target. The path check passes because the name is inside the expected directory.

## When to classify a finding here

- A privileged Windows service writes to or deletes a path in a directory other users can write.
- The code trusts the file name and does not check the link count or reparse point.

## Evidence to cite

- The file operation and the directory ACL that allows another user to create links, at `file:line`.
- The missing link count or reparse point check.

## Fix

- Apply the [CWE-22](cwe-22.md) path traversal fix.
- Restrict the directory to the service account, and open files with a share mode that does not follow links.
- Check the link count and reparse point attributes before writing or deleting.

## Examples

- [Go](../../../examples/go/a01-broken-access-control/classifications/cwe-65.md)
- [Python](../../../examples/python/a01-broken-access-control/classifications/cwe-65.md)
- [Vanilla PHP](../../../examples/php/vanilla/a01-broken-access-control/classifications/cwe-65.md)
- [Laravel](../../../examples/php/laravel/a01-broken-access-control/classifications/cwe-65.md)
- [Symfony](../../../examples/php/symfony/a01-broken-access-control/classifications/cwe-65.md)
- [Node.js](../../../examples/javascript/node/a01-broken-access-control/classifications/cwe-65.md)
- [Next.js](../../../examples/javascript/nextjs/a01-broken-access-control/classifications/cwe-65.md)

