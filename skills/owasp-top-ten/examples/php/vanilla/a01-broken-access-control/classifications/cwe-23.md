# A01:2025 Broken Access Control: CWE-23 Relative Path Traversal

Reference: [CWE-23](../../../../../references/a01-broken-access-control/classifications/cwe-23.md)

## Vulnerable

```php
$name = ltrim($_GET['file'] ?? '', '/');
readfile(__DIR__ . '/reports/' . $name);
```

The leading separator is removed, but `?file=../config.php` is still a relative path with a `..` segment and reads outside `reports`.

## Fixed

```php
$root = realpath(__DIR__ . '/reports');
$name = $_GET['file'] ?? '';
$segments = preg_split('#[/\\\\]#', $name) ?: [];

if (
    $root === false
    || $name === ''
    || str_starts_with($name, '/')
    || in_array('', $segments, true)
    || in_array('.', $segments, true)
    || in_array('..', $segments, true)
) {
    http_response_code(404);
    exit;
}

$candidate = $root . DIRECTORY_SEPARATOR . str_replace(['/', '\\'], DIRECTORY_SEPARATOR, $name);
$path = realpath($candidate);
if ($path === false || !str_starts_with($path, $root . DIRECTORY_SEPARATOR)) {
    http_response_code(404);
    exit;
}

header('Content-Type: application/pdf');
readfile($path);
```

## Why it is fixed

The request value is split on both separators and rejected when a `.` or `..` segment is present, so a relative traversal never reaches the filesystem call. The absolute prefix check stays as a second guard, and `realpath` plus the root prefix keeps the resolved file inside `reports`. Every rejection returns the same 404.

## Test idea

Request `?file=../config.php`, `?file=2025/../../.env`, and `?file=2025/q4.pdf`. Expect 404 with no body for the first two and 200 with the PDF for the nested name.
