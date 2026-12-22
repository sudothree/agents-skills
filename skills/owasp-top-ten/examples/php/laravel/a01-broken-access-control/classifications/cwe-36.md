# A01:2025 Broken Access Control: CWE-36 Absolute Path Traversal

Reference: [CWE-36](../../../../../references/a01-broken-access-control/classifications/cwe-36.md)

## Vulnerable

```php
Route::get('/attachments/download', function (Request $request) {
    return response()->file((string) $request->query('file', ''));
});
```

`response()->file` receives the request value as an absolute path, so `?file=/etc/passwd` serves a file outside the attachments directory.

## Fixed

```php
Route::get('/attachments/download', function (Request $request) {
    $root = realpath(storage_path('attachments'));
    $name = (string) $request->query('file', '');

    if (
        $root === false
        || $name === ''
        || preg_match('#^([/\\\\]|[A-Za-z]:|\?\?\\\\#', $name) === 1
    ) {
        abort(404);
    }

    $candidate = $root . DIRECTORY_SEPARATOR . $name;
    if (is_link($candidate)) {
        abort(404);
    }

    $path = realpath($candidate);
    if ($path === false || !str_starts_with($path, $root . DIRECTORY_SEPARATOR)) {
        abort(404);
    }

    return response()->file($path);
});
```

## Why it is fixed

The pattern refuses a leading separator, a drive letter, and a device prefix, so an absolute value cannot be handed to the file response. The relative value is joined under the resolved root, the prefix check keeps it there, and a symlink is refused before resolution. `abort(404)` returns the same response for a rejected value and a missing file.

## Test idea

Request `/attachments/download?file=/etc/passwd`, `?file=C:\Windows\win.ini`, and `?file=scan-4411.pdf`. Expect 404 for the first two and 200 with the PDF for the valid name.
