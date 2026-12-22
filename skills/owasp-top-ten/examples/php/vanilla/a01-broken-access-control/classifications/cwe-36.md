# A01:2025 Broken Access Control: CWE-36 Absolute Path Traversal

Reference: [CWE-36](../../../../../references/a01-broken-access-control/classifications/cwe-36.md)

## Vulnerable

```php
$file = $_GET['file'] ?? '';
readfile($file);
```

The request value is used as an absolute path, so `?file=/etc/passwd` or `?file=C:\Windows\win.ini` reads any file the web user can open.

## Fixed

```php
$root = realpath(__DIR__ . '/attachments');
$name = $_GET['file'] ?? '';

if (
    $root === false
    || $name === ''
    || preg_match('#^([/\\\\]|[A-Za-z]:|\?\?\\\\#', $name) === 1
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

The leading `/` or `\` case, a drive letter, and a device path prefix are rejected before the value is joined, so an absolute value can no longer replace the intended directory. `realpath` resolves the candidate, the prefix check keeps it under `attachments`, and a symlink is refused. Every rejection returns the same 404.

## Test idea

Request `?file=/etc/passwd`, `?file=C:\Windows\win.ini`, and `?file=scan-4411.pdf`. Expect 404 with no body for the first two and 200 with the PDF for the valid name.
