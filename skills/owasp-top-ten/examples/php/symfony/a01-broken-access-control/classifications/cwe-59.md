# A01:2025 Broken Access Control: CWE-59 Improper Link Resolution Before File Access ('Link Following')

Reference: [CWE-59](../../../../../references/a01-broken-access-control/classifications/cwe-59.md)

## Vulnerable

```php
final class ExportController extends AbstractController
{
    public function show(string $name): Response
    {
        $path = $this->getParameter('kernel.project_dir') . '/var/exports/' . $name;

        if (!is_file($path)) {   // follows a link to its target
            throw $this->createNotFoundException();
        }

        return $this->file($path);  // resolves the link again
    }
}
```

The check and the file response resolve the name separately, so a link placed in `var/exports` decides which file leaves the application.

## Fixed

```php
final class ExportController extends AbstractController
{
    public function show(string $name): Response
    {
        $root = realpath($this->getParameter('kernel.project_dir') . '/var/exports');
        if ($root === false || $name === '' || basename($name) !== $name) {
            throw $this->createNotFoundException();
        }

        $path = $root . DIRECTORY_SEPARATOR . $name;
        $before = @lstat($path);
        if ($before === false || ($before['mode'] & 0170000) !== 0100000) {
            throw $this->createNotFoundException();
        }

        $handle = fopen($path, 'rb');
        if ($handle === false) {
            throw $this->createNotFoundException();
        }

        $after = fstat($handle);
        if ($after === false || $after['ino'] !== $before['ino'] || $after['dev'] !== $before['dev']) {
            fclose($handle);
            throw $this->createNotFoundException();
        }

        return new StreamedResponse(function () use ($handle): void {
            fpassthru($handle);
            fclose($handle);
        }, 200, ['Content-Type' => 'text/csv']);
    }
}
```

## Why it is fixed

`lstat` reports the link itself, so a symlink fails the regular-file test and is never opened as a target. The open handle is compared with that result by inode and device, which detects a replacement between the check and the read, and the body streams from the verified handle. Every rejection uses `createNotFoundException`, so a link and a missing file are indistinguishable.

## Test idea

Create a symlink `var/exports/latest.csv` that points at `/etc/passwd`, then request `/exports/latest.csv` with `KernelBrowser`. Expect 404 with no body. Request `/exports/export-2026-01.csv` and expect 200 with the CSV.
