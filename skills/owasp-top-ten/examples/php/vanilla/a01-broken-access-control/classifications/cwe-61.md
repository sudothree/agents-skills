# A01:2025 Broken Access Control: CWE-61 UNIX Symbolic Link (Symlink) Following

Reference: [CWE-61](../../../../../references/a01-broken-access-control/classifications/cwe-61.md)

## Vulnerable

```php
$name = $_POST['name'] ?? '';
$path = __DIR__ . '/thumbs/' . $name;

file_put_contents($path, $data);
```

The thumbnail job runs as a privileged user and `file_put_contents` follows a symlink, so a link created by the uploader, such as `session-42.png -> /etc/cron.d/nightly`, redirects the write to a file the uploader cannot write directly.

## Fixed

```php
$root = realpath(__DIR__ . '/thumbs');
$name = $_POST['name'] ?? '';

if ($root === false || $name === '' || basename($name) !== $name) {
    http_response_code(400);
    exit;
}

$path = $root . DIRECTORY_SEPARATOR . $name;
$handle = @fopen($path, 'xb');  // O_CREAT | O_EXCL: fails on any existing path
if ($handle === false) {
    $logger->warning('thumbnail write refused', ['path' => $path]);
    http_response_code(409);
    exit;
}

$stat = fstat($handle);
if ($stat === false || ($stat['mode'] & 0170000) !== 0100000 || $stat['nlink'] !== 1) {
    fclose($handle);
    $logger->warning('thumbnail write refused', ['path' => $path]);
    http_response_code(409);
    exit;
}

fwrite($handle, $data);
fclose($handle);
```

## Why it is fixed

The `x` mode sets `O_CREAT | O_EXCL`, so the open fails when the path already exists, including when it exists as a symlink. `fstat` then confirms on the descriptor that the new file is a regular file with a single link, and the write uses that same handle. The job never resolves a name that another account controls, and per-account upload directories keep the location out of reach.

## Test idea

As the uploader, create a symlink `thumbs/session-42.png` that points at `/etc/cron.d/nightly`, then post `name=session-42.png`. Expect 409, one warning log with the refused path, no change to `/etc/cron.d/nightly`, and 204 with a new regular file for `name=session-43.png`.
