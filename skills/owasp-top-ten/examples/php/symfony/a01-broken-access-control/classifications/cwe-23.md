# A01:2025 Broken Access Control: CWE-23 Relative Path Traversal

Reference: [CWE-23](../../../../../references/a01-broken-access-control/classifications/cwe-23.md)

## Vulnerable

```php
final class ReportController extends AbstractController
{
    public function download(Request $request): BinaryFileResponse
    {
        $name = ltrim((string) $request->query->get('file', ''), '/');

        return new BinaryFileResponse(
            $this->getParameter('kernel.project_dir') . '/var/reports/' . $name,
        );
    }
}
```

The leading separator is stripped, but `?file=../.env.local` is still a relative path with a `..` segment and serves a file outside `var/reports`.

## Fixed

```php
final class ReportController extends AbstractController
{
    public function download(Request $request): Response
    {
        $root = realpath($this->getParameter('kernel.project_dir') . '/var/reports');
        $name = (string) $request->query->get('file', '');
        $segments = preg_split('#[/\\\\]#', $name) ?: [];

        if (
            $root === false
            || $name === ''
            || str_starts_with($name, '/')
            || in_array('', $segments, true)
            || in_array('.', $segments, true)
            || in_array('..', $segments, true)
        ) {
            throw $this->createNotFoundException();
        }

        $candidate = $root . DIRECTORY_SEPARATOR . implode(DIRECTORY_SEPARATOR, $segments);
        $path = realpath($candidate);
        if ($path === false || !str_starts_with($path, $root . DIRECTORY_SEPARATOR)) {
            throw $this->createNotFoundException();
        }

        return $this->file($path);
    }
}
```

## Why it is fixed

The value is split on both separators and refused when a segment is empty, `.`, or `..`, so the traversal input is gone before the path is built. The absolute prefix check remains, the resolved path must stay under the resolved root, and `createNotFoundException` returns the same 404 for a rejected value and a missing report.

## Test idea

With `KernelBrowser`, request `/reports/download?file=2025/../../.env.local`, `?file=../.env.local`, and `?file=2025/q4.pdf`. Expect 404 for the first two and 200 with the PDF for the nested name.
