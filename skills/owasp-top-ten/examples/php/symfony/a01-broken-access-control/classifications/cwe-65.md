# A01:2025 Broken Access Control: CWE-65 Windows Hard Link

Reference: [CWE-65](../../../../../references/a01-broken-access-control/classifications/cwe-65.md)

## Vulnerable

```php
final class AuditLogController extends AbstractController
{
    #[Route('/internal/audit-log', methods: ['POST'])]
    public function append(Request $request): Response
    {
        $name = (string) $request->request->get('name', '');
        $path = 'C:\\ProgramData\\Ledger\\logs\\' . $name;

        file_put_contents($path, (string) $request->getContent(), FILE_APPEND);

        return new Response(null, 204);
    }
}
```

The controller runs as the service account and appends into a folder a standard user can write. A hard link `audit.log` to `C:\Windows\System32\drivers\etc\hosts` keeps the path in the expected folder, so the privileged append modifies the protected file.

## Fixed

```php
final class AuditLogController extends AbstractController
{
    #[Route('/internal/audit-log', methods: ['POST'])]
    public function append(Request $request, LoggerInterface $logger): Response
    {
        $name = (string) $request->request->get('name', '');
        $dir = 'C:\\ProgramData\\Ledger\\logs';

        if ($name === '' || basename($name) !== $name) {
            throw new BadRequestHttpException('invalid log name');
        }

        $path = $dir . DIRECTORY_SEPARATOR . $name;
        $before = @lstat($path);
        if ($before === false || ($before['mode'] & 0170000) !== 0100000 || $before['nlink'] !== 1) {
            $logger->warning('audit log write refused', ['path' => $path]);
            throw new ConflictHttpException('refusing linked audit log');
        }

        $handle = fopen($path, 'ab');
        if ($handle === false) {
            $logger->warning('audit log write refused', ['path' => $path]);
            throw new ConflictHttpException('refusing linked audit log');
        }

        $after = fstat($handle);
        if ($after === false || $after['nlink'] !== 1 || $after['ino'] !== $before['ino']) {
            fclose($handle);
            $logger->warning('audit log write refused', ['path' => $path]);
            throw new ConflictHttpException('refusing linked audit log');
        }

        fwrite($handle, (string) $request->getContent());
        fclose($handle);

        return new Response(null, 204);
    }
}
```

## Why it is fixed

A hard link carries the same object with `nlink` of 2 or more, and both `lstat` and `fstat` report that, so the append is refused before any write. The inode comparison between the `lstat` result and the opened handle detects a swap between the check and the write, and the bytes go through the checked handle. Every refusal is logged and the folder ACL keeps write access on the service account, so a standard user cannot create links there.

## Test idea

As a standard user run `mklink /H C:\ProgramData\Ledger\logs\audit.log C:\Windows\System32\drivers\etc\hosts`, then post `name=audit.log` with `KernelBrowser`. Expect 409, one warning log with the refused path, and no change to the hosts file. Post `name=audit-2026-01.log` and expect 204 with the bytes appended.
