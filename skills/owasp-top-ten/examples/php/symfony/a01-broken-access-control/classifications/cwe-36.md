# A01:2025 Broken Access Control: CWE-36 Absolute Path Traversal

Reference: [CWE-36](../../../../../references/a01-broken-access-control/classifications/cwe-36.md)

## Vulnerable

```php
final class AttachmentController extends AbstractController
{
    public function download(Request $request): BinaryFileResponse
    {
        return new BinaryFileResponse((string) $request->query->get('file', ''));
    }
}
```

`BinaryFileResponse` takes the request value as a path, so `?file=/etc/passwd` or `?file=C:\Windows\win.ini` serves an arbitrary file.

## Fixed

```php
final class AttachmentController extends AbstractController
{
    public function download(Request $request): Response
    {
        $root = realpath($this->getParameter('kernel.project_dir') . '/var/attachments');
        $name = (string) $request->query->get('file', '');

        if (
            $root === false
            || $name === ''
            || preg_match('#^([/\\\\]|[A-Za-z]:|\?\?\\\\#', $name) === 1
        ) {
            throw $this->createNotFoundException();
        }

        $candidate = $root . DIRECTORY_SEPARATOR . $name;
        if (is_link($candidate)) {
            throw $this->createNotFoundException();
        }

        $path = realpath($candidate);
        if ($path === false || !str_starts_with($path, $root . DIRECTORY_SEPARATOR)) {
            throw $this->createNotFoundException();
        }

        return $this->file($path);
    }
}
```

## Why it is fixed

The absolute forms are rejected before the join: a leading separator, a drive letter, and a device prefix. The remaining value is resolved under the fixed root and must stay there, and a symlink is refused. `createNotFoundException` returns the same 404 for a rejected value and a missing file, so the response does not reveal whether the path exists.

## Test idea

With `KernelBrowser`, request `/attachments/download?file=/etc/passwd`, `?file=C:\Windows\win.ini`, and `?file=scan-4411.pdf`. Expect 404 for the first two and 200 with the PDF for the valid name.
