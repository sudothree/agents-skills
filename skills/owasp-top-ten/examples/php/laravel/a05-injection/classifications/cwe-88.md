# A05:2025 Injection: CWE-88 Improper Neutralization of Argument Delimiters in a Command ('Argument Injection')

Reference: [CWE-88](../../../../../references/a05-injection/classifications/cwe-88.md)

## Vulnerable

```php
final class ImportController
{
    public function store(Request $request): JsonResponse
    {
        $name = (string) $request->query('archive', '');

        try {
            Process::path('/srv/import')
                ->timeout(60)
                ->run(['tar', '-xzf', $name])
                ->throw();
        } catch (ProcessFailedException $error) {
            Log::error('import failed', ['error' => $error]);

            return response()->json(['error' => 'import failed'], 500);
        }

        return response()->json(status: 204);
    }
}
```

The array argument list avoids the shell and `Process` escapes nothing because there is nothing to escape, but `tar` still reads a value that starts with `--` as an option, so `--checkpoint-action=exec=sh` runs a command.

## Fixed

```php
final class ImportController
{
    public function store(Request $request): JsonResponse
    {
        $data = $request->validate([
            'archive' => ['required', 'string', 'regex:/\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z/'],
        ]);

        try {
            Process::path('/srv/import')
                ->timeout(60)
                ->run(['tar', '-xzf', '--', $data['archive']])
                ->throw();
        } catch (ProcessFailedException $error) {
            Log::error('import failed', ['error' => $error]);

            return response()->json(['error' => 'import failed'], 500);
        }

        return response()->json(status: 204);
    }
}
```

## Why it is fixed

Validation rejects any name that does not start with a letter or digit and stay inside the filename alphabet, so a leading `-` or `--` produces a 422 response and the command never starts. `--` ends option parsing before the filename, so the operand cannot be read as an option even if the rule is loosened later. `Process::path()` sets the working directory, which removes `-C` from the argument list and leaves one operand after the separator.

## Test idea

Send `POST /imports?archive=--checkpoint-action=exec=sh` and assert the fixed route returns 422 with an `archive` error and `/srv/import` gains no file, while the vulnerable route runs `sh` and creates the checkpoint file. Send `archive=orders-2026.tar.gz` and assert 204.
