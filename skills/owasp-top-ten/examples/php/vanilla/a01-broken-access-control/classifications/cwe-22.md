# A01:2025 Broken Access Control: CWE-22 Improper Limitation of a Pathname to a Restricted Directory

Reference: [CWE-22](../../../../../references/a01-broken-access-control/classifications/cwe-22.md)

## Vulnerable

```php
$name = $_GET['file'] ?? '';
readfile(__DIR__ . '/invoices/' . $name);
```

A request with `file=../../etc/passwd` concatenates onto the directory and reads outside it.

## Fixed

```php
$root = realpath(__DIR__ . '/invoices');
$name = $_GET['file'] ?? '';

if (
    $root === false
    || $name === ''
    || basename($name) !== $name
    || $name === '.'
    || $name === '..'
) {
    http_response_code(404);
    exit;
}

$candidate = $root . DIRECTORY_SEPARATOR . $name;
if (is_link($candidate)) {
    http_response_code(404);
    exit;
}

$path = realpath($candidate);
if ($path === false || !str_starts_with($path, $root . DIRECTORY_SEPARATOR)) {
    http_response_code(404);
    exit;
}

header('Content-Type: application/pdf');
readfile($path);
```

## Why it is fixed

The `basename` comparison rejects any value with a directory component, and the explicit `.` and `..` checks close the remaining cases. `realpath` resolves the candidate, the prefix check keeps it under the fixed root, and `is_link` rejects a symlink before resolution. Every failure returns the same 404.

## Test idea

Request `?file=../../etc/passwd`, `?file=/etc/passwd`, and `?file=invoice-1001.pdf`. Expect 404 for the first two and 200 only for the valid name. Add a symlink under `invoices` that points to `/etc/passwd` and expect 404 for it as well.
