# A05:2025 Injection: CWE-94 Improper Control of Generation of Code ('Code Injection')

Reference: [CWE-94](../../../../../references/a05-injection/classifications/cwe-94.md)

## Vulnerable

```php
final class HookController
{
    public function run(Request $request): Response
    {
        $name = (string) $request->input('name', '');
        $path = storage_path('hooks/current.php');

        File::put($path, "<?php\necho 'hook: ".$name."';\n");

        $output = Process::run([PHP_BINARY, $path])->output();

        return response($output, 200, ['Content-Type' => 'text/plain; charset=UTF-8']);
    }
}
```

The request value is concatenated into PHP source, written into the storage directory, and executed, so a quote closes the string literal and the rest of the value is generated as code.

## Fixed

```php
final class HookController
{
    public function run(Request $request): Response
    {
        $name = (string) $request->input('name', '');

        // resources/hooks/run.php is tracked in the repository and never
        // rewritten. It prints 'hook: ' . ($argv[1] ?? '').
        $result = Process::timeout(10)
            ->run([PHP_BINARY, resource_path('hooks/run.php'), $name]);

        if ($result->failed()) {
            Log::error('hook failed', ['error' => $result->errorOutput()]);

            return response()->json(['error' => 'internal error'], 500);
        }

        return response($result->output(), 200, ['Content-Type' => 'text/plain; charset=UTF-8']);
    }
}
```

## Why it is fixed

The script that runs is a tracked file with fixed source, so no request value can close a quote or add a statement to the file PHP executes. The label travels as the third array item and reaches the script as `argv[1]`, where it is printed as data. `File::put` no longer writes PHP into `storage/`, so the application has no code generation path that request data can influence.

## Test idea

Post `name='; system('id'); echo '` and assert the fixed route returns `hook: '; system('id'); echo '` with no uid line, while the vulnerable route prints the uid of the PHP worker. Post `name=ada` and assert the fixed response body is `hook: ada`.
