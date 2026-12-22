# A01:2025 Broken Access Control: CWE-61 UNIX Symbolic Link (Symlink) Following

Reference: [CWE-61](../../../../../references/a01-broken-access-control/classifications/cwe-61.md)

## Vulnerable

```php
final class ThumbnailController extends AbstractController
{
    public function store(Request $request): Response
    {
        $name = (string) $request->request->get('name', '');
        $path = $this->getParameter('kernel.project_dir') . '/var/thumbs/' . $name;

        file_put_contents($path, (string) $request->getContent());

        return new Response(null, 204);
    }
}
```

The worker that renders thumbnails runs with more privilege than the uploader, and `file_put_contents` follows a symlink, so `session-42.png -> /etc/cron.d/nightly` turns the thumbnail write into a write to that target.

## Fixed

```php
final class ThumbnailController extends AbstractController
{
    public function store(Request $request, LoggerInterface $logger): Response
    {
        $root = realpath($this->getParameter('kernel.project_dir') . '/var/thumbs');
        $name = (string) $request->request->get('name', '');

        if ($root === false || $name === '' || basename($name) !== $name) {
            throw new BadRequestHttpException('invalid thumbnail name');
        }

        $path = $root . DIRECTORY_SEPARATOR . $name;
        $handle = @fopen($path, 'xb');
        if ($handle === false) {
            $logger->warning('thumbnail write refused', ['path' => $path]);
            throw new ConflictHttpException('thumbnail already exists');
        }

        $stat = fstat($handle);
        if ($stat === false || ($stat['mode'] & 0170000) !== 0100000 || $stat['nlink'] !== 1) {
            fclose($handle);
            $logger->warning('thumbnail write refused', ['path' => $path]);
            throw new ConflictHttpException('thumbnail is not a regular file');
        }

        fwrite($handle, (string) $request->getContent());
        fclose($handle);

        return new Response(null, 204);
    }
}
```

## Why it is fixed

The `xb` mode adds `O_CREAT | O_EXCL`, so an existing path, including a symlink placed by the uploader, makes the open fail before any target is touched. `fstat` confirms on the descriptor that the created entry is a regular file with a single link, and the content is written through that descriptor. Each rejection is logged and returns conflict, so the caller cannot tell which case occurred.

## Test idea

Create a symlink `var/thumbs/session-42.png` that points at `/etc/cron.d/nightly`, then post `name=session-42.png` with `KernelBrowser`. Expect 409, one warning log with the refused path, no change to `/etc/cron.d/nightly`, and 204 with a new regular file for `name=session-43.png`.
