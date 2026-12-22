# A01:2025 Broken Access Control: CWE-22 Improper Limitation of a Pathname to a Restricted Directory

Reference: [CWE-22](../../../../../references/a01-broken-access-control/classifications/cwe-22.md)

## Vulnerable

```php
final class InvoiceController extends AbstractController
{
    public function download(Request $request): BinaryFileResponse
    {
        $name = (string) $request->query->get('file', '');

        return new BinaryFileResponse(
            $this->getParameter('kernel.project_dir') . '/var/invoices/' . $name,
        );
    }
}
```

A request with `file=../../.env.local` serves a file outside the invoice directory.

## Fixed

```php
final class InvoiceController extends AbstractController
{
    public function download(Request $request): Response
    {
        $root = realpath($this->getParameter('kernel.project_dir') . '/var/invoices');
        $name = (string) $request->query->get('file', '');

        if ($root === false || $name === '' || basename($name) !== $name) {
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

The `basename` comparison rejects any value with a directory component. The candidate is rejected when it is a symlink, and the resolved path is checked to stay under the resolved root. `createNotFoundException` gives the same 404 for a missing file and a rejected path.

## Test idea

Request `/invoices/download?file=../../.env.local`, `?file=/etc/passwd`, and `?file=invoice-1001.pdf` with `KernelBrowser`. Expect 404 for the first two and 200 only for the valid name. Add a symlink in `var/invoices` that points outside the root and expect 404.
