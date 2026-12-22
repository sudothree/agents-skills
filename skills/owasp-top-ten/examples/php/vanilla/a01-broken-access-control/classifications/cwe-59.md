# A01:2025 Broken Access Control: CWE-59 Improper Link Resolution Before File Access ('Link Following')

Reference: [CWE-59](../../../../../references/a01-broken-access-control/classifications/cwe-59.md)

## Vulnerable

```php
$path = __DIR__ . '/exports/' . ($_GET['name'] ?? '');

if (!is_file($path)) {   // follows a link to its target
    http_response_code(404);
    exit;
}

readfile($path);         // resolves the link again
```

The check resolves the link and the read resolves it a second time, so a link placed in `exports` selects the file that is returned.

## Fixed

```php
$root = realpath(__DIR__ . '/exports');
$name = $_GET['name'] ?? '';

if ($root === false || $name === '' || basename($name) !== $name) {
    http_response_code(404);
    exit;
}

$path = $root . DIRECTORY_SEPARATOR . $name;
$before = @lstat($path);
if ($before === false || ($before['mode'] & 0170000) !== 0100000) {
    http_response_code(404);
    exit;
}

$handle = fopen($path, 'rb');
if ($handle === false) {
    http_response_code(404);
    exit;
}

$after = fstat($handle);
if ($after === false || $after['ino'] !== $before['ino'] || $after['dev'] !== $before['dev']) {
    fclose($handle);
    http_response_code(404);
    exit;
}

header('Content-Type: text/csv');
fpassthru($handle);
fclose($handle);
```

## Why it is fixed

`lstat` inspects the name itself, so a symlink fails the regular-file test because its mode is a link rather than a file. The handle that is finally read is compared with the `lstat` result by inode and device, so a swap between the two calls is detected. Only a regular file opened under the fixed root reaches `fpassthru`, and each failure returns the same 404.

## Test idea

Create a symlink `exports/latest.csv` that points at `/etc/passwd` and request `?name=latest.csv`. Expect 404 with no body. Request `?name=export-2026-01.csv` and expect 200 with the CSV.
