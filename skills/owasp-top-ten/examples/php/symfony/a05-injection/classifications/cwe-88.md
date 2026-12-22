# A05:2025 Injection: CWE-88 Improper Neutralization of Argument Delimiters in a Command ('Argument Injection')

Reference: [CWE-88](../../../../../references/a05-injection/classifications/cwe-88.md)

## Vulnerable

```php
#[Route('/imports', methods: ['POST'])]
public function store(Request $request): JsonResponse
{
    $name = (string) $request->query->get('archive', '');

    try {
        (new Process(['tar', '-xzf', $name]))
            ->setWorkingDirectory('/srv/import')
            ->setTimeout(60)
            ->mustRun();
    } catch (ProcessFailedException $error) {
        $this->logger->error('import failed', ['error' => $error]);

        return new JsonResponse(['error' => 'import failed'], 500);
    }

    return new JsonResponse(null, 204);
}
```

The argument array avoids the shell, but `tar` parses each array item as either an option or an operand, so a name that starts with `--` is read as an option and `--checkpoint-action=exec=sh` runs a command.

## Fixed

```php
#[Route('/imports', methods: ['POST'])]
public function store(Request $request): JsonResponse
{
    $name = (string) $request->query->get('archive', '');
    if (preg_match('/\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z/', $name) !== 1) {
        return new JsonResponse(['error' => 'invalid archive name'], 400);
    }

    try {
        (new Process(['tar', '-xzf', '--', $name]))
            ->setWorkingDirectory('/srv/import')
            ->setTimeout(60)
            ->mustRun();
    } catch (ProcessFailedException $error) {
        $this->logger->error('import failed', ['error' => $error]);

        return new JsonResponse(['error' => 'import failed'], 500);
    }

    return new JsonResponse(null, 204);
}
```

## Why it is fixed

The pattern requires an alphanumeric first character, so a value that starts with `-` or `--` returns 400 with `invalid archive name` and no process is created. `--` ends option parsing, so the filename operand cannot be reinterpreted as an option even if someone later edits the pattern. `setWorkingDirectory` replaces `-C`, which keeps the argument list free of options after the separator.

## Test idea

Send `POST /imports?archive=--checkpoint-action=exec=sh` and assert the fixed controller returns 400 with `{"error":"invalid archive name"}` and `/srv/import` stays empty, while the vulnerable controller runs `sh` and writes the checkpoint file. Send `archive=orders-2026.tar.gz` and assert 204.
