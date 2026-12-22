# A01:2025 Broken Access Control: CWE-65 Windows Hard Link

Reference: [CWE-65](../../../../../references/a01-broken-access-control/classifications/cwe-65.md)

## Vulnerable

```php
$name = $_POST['name'] ?? '';
$path = 'C:\\ProgramData\\Ledger\\logs\\' . $name;

file_put_contents($path, $line, FILE_APPEND);
```

The script runs as the service account and appends into a folder a standard user can write. A hard link named `audit.log` that points at `C:\Windows\System32\drivers\etc\hosts` keeps the path in the expected folder, so the append lands on the protected file.

## Fixed

```php
$name = $_POST['name'] ?? '';
$dir = 'C:\\ProgramData\\Ledger\\logs';

if ($name === '' || basename($name) !== $name) {
    http_response_code(400);
    exit;
}

$path = $dir . DIRECTORY_SEPARATOR . $name;
$before = @lstat($path);
if ($before === false || ($before['mode'] & 0170000) !== 0100000 || $before['nlink'] !== 1) {
    $logger->warning('audit log write refused', ['path' => $path]);
    http_response_code(409);
    exit;
}

$handle = fopen($path, 'ab');
if ($handle === false) {
    $logger->warning('audit log write refused', ['path' => $path]);
    http_response_code(409);
    exit;
}

$after = fstat($handle);
if ($after === false || $after['nlink'] !== 1 || $after['ino'] !== $before['ino']) {
    fclose($handle);
    $logger->warning('audit log write refused', ['path' => $path]);
    http_response_code(409);
    exit;
}

fwrite($handle, $line);
fclose($handle);
```

## Why it is fixed

`lstat` and `fstat` both expose `nlink`, so a hard link shows 2 or more and is refused before anything is written. Comparing the inode from `lstat` with the inode of the opened handle catches a replacement between the check and the write, and the bytes go through the verified handle. The folder ACL grants write access only to the service account, so a standard user cannot create a link there.

## Test idea

As a standard user run `mklink /H C:\ProgramData\Ledger\logs\audit.log C:\Windows\System32\drivers\etc\hosts`, then post `name=audit.log`. Expect 409, one warning log with the refused path, and no change to the hosts file. Post `name=audit-2026-01.log` and expect 204 with the line appended.
