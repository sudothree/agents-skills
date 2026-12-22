# A01:2025 Broken Access Control: CWE-23 Relative Path Traversal

Reference: [CWE-23](../../../../../references/a01-broken-access-control/classifications/cwe-23.md)

## Vulnerable

```php
Route::get('/reports/download', function (Request $request) {
    $name = ltrim((string) $request->query('file', ''), '/');

    return response()->file(storage_path('reports/' . $name));
});
```

`ltrim` only blocks an absolute value, so `?file=2025/../../.env` is a relative path whose `..` segments read outside the `reports` directory.

## Fixed

```php
Route::get('/reports/download', function (Request $request) {
    $root = realpath(storage_path('reports'));
    $name = (string) $request->query('file', '');
    $segments = preg_split('#[/\\\\]#', $name) ?: [];

    if (
        $root === false
        || $name === ''
        || str_starts_with($name, '/')
        || in_array('', $segments, true)
        || in_array('.', $segments, true)
        || in_array('..', $segments, true)
    ) {
        abort(404);
    }

    $candidate = $root . DIRECTORY_SEPARATOR . implode(DIRECTORY_SEPARATOR, $segments);
    $path = realpath($candidate);
    if ($path === false || !str_starts_with($path, $root . DIRECTORY_SEPARATOR)) {
        abort(404);
    }

    return response()->file($path);
});
```

## Why it is fixed

Splitting on both separators and rejecting empty, `.`, and `..` segments removes the traversal input before any path is built. The resolved path must still sit under the resolved root, and an absolute value is refused explicitly. `abort(404)` gives the same response for a rejected value and a missing report, so nothing distinguishes the two cases.

## Test idea

Request `/reports/download?file=2025/../../.env`, `?file=../.env`, and `?file=2025/q4.pdf`. Expect 404 for the first two and 200 with the PDF for the nested name.
