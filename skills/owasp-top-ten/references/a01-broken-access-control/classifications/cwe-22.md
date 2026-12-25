# CWE-22: Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')

Source: [CWE-22](https://cwe.mitre.org/data/definitions/22.html)
Category: [A01:2025 Broken Access Control](../a01-broken-access-control.md)
ASVS: 5.3.2 (V5.3 File Storage)

## What fails

The application builds a file path from external input and intends to keep it under a restricted directory, but special elements such as `..` or an absolute path let the result resolve outside that directory. The result can expose or overwrite files the caller should not reach.

## When to classify a finding here

- A file open, write, or serve call uses a name from the request directly or through `filepath.Join` without a root containment check.
- The request can include `..`, a path separator, an absolute path, or a symlink that escapes the intended directory.

## Evidence to cite

- The request input and the file path construction, at `file:line`.
- The `os.Open`, `http.ServeFile`, or equivalent call that uses the resolved path.

## Fix

- Map requests to fixed internal names or accept only a base name with no separators.
- Join under a fixed root, clean the result, reject symlinks, and verify the resolved path stays inside the root before opening or serving it.

## Examples

- [Go](../../../examples/go/a01-broken-access-control/classifications/cwe-22.md)
- [Python](../../../examples/python/a01-broken-access-control/classifications/cwe-22.md)
- [Vanilla PHP](../../../examples/php/vanilla/a01-broken-access-control/classifications/cwe-22.md)
- [Laravel](../../../examples/php/laravel/a01-broken-access-control/classifications/cwe-22.md)
- [Symfony](../../../examples/php/symfony/a01-broken-access-control/classifications/cwe-22.md)
- [Node.js](../../../examples/javascript/node/a01-broken-access-control/classifications/cwe-22.md)
- [Next.js](../../../examples/javascript/nextjs/a01-broken-access-control/classifications/cwe-22.md)

