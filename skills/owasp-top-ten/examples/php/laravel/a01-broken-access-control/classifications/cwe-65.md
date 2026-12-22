# A01:2025 Broken Access Control: CWE-65 Windows Hard Link

Reference: [CWE-65](../../../../../references/a01-broken-access-control/classifications/cwe-65.md)

## Vulnerable

```php
Route::post('/internal/audit-log', function (Request $request) {
    $name = (string) $request->input('name', '');
    $path = 'C:\\ProgramData\\Ledger\\logs\\' . $name;

    file_put_contents($path, $request->getContent(), FILE_APPEND);

    return response()->noContent();
});
```

The endpoint runs under the service account and appends into a folder a standard user can write. A hard link `audit.log` that points at `C:\Windows\System32\drivers\etc\hosts` keeps the path inside the expected folder, so the append lands on the protected file.

## Fixed

```php
Route::post('/internal/audit-log', function (Request $request) {
    $name = (string) $request->input('name', '');
    $dir = 'C:\\ProgramData\\Ledger\\logs';

    if ($name === '' || basename($name) !== $name) {
        abort(400);
    }

    $path = $dir . DIRECTORY_SEPARATOR . $name;
    $before = @lstat($path);
    if ($before === false || ($before['mode'] & 0170000) !== 0100000 || $before['nlink'] !== 1) {
        Log::warning('audit log write refused', ['path' => $path]);
        abort(409);
    }

    $handle = fopen($path, 'ab');
    if ($handle === false) {
        Log::warning('audit log write refused', ['path' => $path]);
        abort(409);
    }

    $after = fstat($handle);
    if ($after === false || $after['nlink'] !== 1 || $after['ino'] !== $before['ino']) {
        fclose($handle);
        Log::warning('audit log write refused', ['path' => $path]);
        abort(409);
    }

    fwrite($handle, $request->getContent());
    fclose($handle);

    return response()->noContent();
});
```

## Why it is fixed

The `nlink` value from `lstat` and from `fstat` is 2 or more for a hard link, so the request is refused before the append. Comparing the `lstat` inode with the opened handle inode detects a swap between the check and the write, and the bytes go through the handle that was checked. Laravel logs the refusal, and the folder ACL allows writes only from the service account, so links cannot be created there.

## Test idea

As a standard user run `mklink /H C:\ProgramData\Ledger\logs\audit.log C:\Windows\System32\drivers\etc\hosts`, then post `name=audit.log`. Expect 409, one warning log with the refused path, and an unchanged hosts file. Post `name=audit-2026-01.log` and expect 204 with the bytes appended.
