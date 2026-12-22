# A01:2025 Broken Access Control: CWE-61 UNIX Symbolic Link (Symlink) Following

Reference: [CWE-61](../../../../../references/a01-broken-access-control/classifications/cwe-61.md)

## Vulnerable

```php
Route::post('/thumbnails', function (Request $request) {
    $name = (string) $request->input('name', '');

    file_put_contents(storage_path('app/thumbs/' . $name), $request->getContent());

    return response()->noContent();
});
```

The queue worker runs as a privileged account and `file_put_contents` follows a symlink, so a link such as `session-42.png -> /etc/cron.d/nightly` written by the uploader redirects the thumbnail data into that file.

## Fixed

```php
Route::post('/thumbnails', function (Request $request) {
    $root = realpath(storage_path('app/thumbs'));
    $name = (string) $request->input('name', '');

    if ($root === false || $name === '' || basename($name) !== $name) {
        abort(400);
    }

    $path = $root . DIRECTORY_SEPARATOR . $name;
    $handle = @fopen($path, 'xb');
    if ($handle === false) {
        Log::warning('thumbnail write refused', ['path' => $path]);
        abort(409);
    }

    $stat = fstat($handle);
    if ($stat === false || ($stat['mode'] & 0170000) !== 0100000 || $stat['nlink'] !== 1) {
        fclose($handle);
        Log::warning('thumbnail write refused', ['path' => $path]);
        abort(409);
    }

    fwrite($handle, $request->getContent());
    fclose($handle);

    return response()->noContent();
});
```

## Why it is fixed

The `xb` mode maps to `O_CREAT | O_EXCL`, so the open fails when the path already exists, which includes a symlink planted by the uploader. `fstat` verifies on the descriptor that the new file is a regular file with one link, and the write uses the handle that was checked. Only a fresh file under the resolved thumbnail root can be created.

## Test idea

Create a symlink `storage/app/thumbs/session-42.png` that points at `/etc/cron.d/nightly`, then post `name=session-42.png`. Expect 409, one warning log with the refused path, no change to `/etc/cron.d/nightly`, and 204 with a new regular file for `name=session-43.png`.
