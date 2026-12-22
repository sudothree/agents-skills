# A01:2025 Broken Access Control: CWE-22 Improper Limitation of a Pathname to a Restricted Directory

Reference: [CWE-22](../../../../../references/a01-broken-access-control/classifications/cwe-22.md)

## Vulnerable

```php
Route::get('/invoices/download', function (Request $request) {
    $name = (string) $request->query('file', '');

    return response()->file(storage_path('invoices/' . $name));
});
```

A request with `file=../../.env` makes `response()->file` read outside the `invoices` directory.

## Fixed

```php
Route::get('/invoices/download', function (Request $request) {
    $root = realpath(storage_path('invoices'));
    $name = (string) $request->query('file', '');

    if ($root === false || $name === '' || basename($name) !== $name) {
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

The `basename` comparison rejects any value with a directory component. The candidate is rejected when it is a symlink, and the resolved path is checked to stay under the resolved root. Missing and rejected paths produce the same 404.

## Test idea

Request `/invoices/download?file=../../.env`, `?file=/etc/passwd`, and `?file=invoice-1001.pdf`. Expect 404 for the first two and 200 only for the valid name. Place a symlink in the invoices directory that points outside the root and expect 404.
