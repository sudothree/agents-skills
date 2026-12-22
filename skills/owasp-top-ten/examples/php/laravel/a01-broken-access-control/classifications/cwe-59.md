# A01:2025 Broken Access Control: CWE-59 Improper Link Resolution Before File Access ('Link Following')

Reference: [CWE-59](../../../../../references/a01-broken-access-control/classifications/cwe-59.md)

## Vulnerable

```php
Route::get('/exports/{name}', function (string $name) {
    $path = storage_path('exports/' . $name);

    if (! is_file($path)) {   // follows a link to its target
        abort(404);
    }

    return response()->file($path);  // resolves the link again
});
```

`is_file` resolves the link and `response()->file` resolves it a second time, so a link in the exports directory chooses the file that is sent.

## Fixed

```php
Route::get('/exports/{name}', function (string $name) {
    $root = realpath(storage_path('exports'));
    if ($root === false || $name === '' || basename($name) !== $name) {
        abort(404);
    }

    $path = $root . DIRECTORY_SEPARATOR . $name;
    $before = @lstat($path);
    if ($before === false || ($before['mode'] & 0170000) !== 0100000) {
        abort(404);
    }

    $handle = fopen($path, 'rb');
    if ($handle === false) {
        abort(404);
    }

    $after = fstat($handle);
    if ($after === false || $after['ino'] !== $before['ino'] || $after['dev'] !== $before['dev']) {
        fclose($handle);
        abort(404);
    }

    return response()->stream(function () use ($handle) {
        fpassthru($handle);
        fclose($handle);
    }, 200, ['Content-Type' => 'text/csv']);
});
```

## Why it is fixed

`lstat` looks at the name rather than the target, so a symlink is refused before any read. The opened handle is verified against the `lstat` inode and device, which catches a swap between the check and the read, and the response body is produced from that same handle. `abort(404)` keeps the response identical to a missing file.

## Test idea

Create a symlink `storage/app/exports/latest.csv` that points at `/etc/passwd` and request `/exports/latest.csv`. Expect 404 with no body. Request `/exports/export-2026-01.csv` and expect 200 with the CSV.
