# A05:2025 Injection: CWE-77 Improper Neutralization of Special Elements used in a Command ('Command Injection')

Reference: [CWE-77](../../../../../references/a05-injection/classifications/cwe-77.md)

## Vulnerable

```php
final class ApplianceController
{
    public function __construct(private readonly ApplianceClient $appliance)
    {
    }

    public function rescan(Request $request): JsonResponse
    {
        $data = $request->validate([
            'index' => ['required', 'string', 'regex:/\A[a-z0-9][a-z0-9-]{0,63}\z/'],
        ]);

        try {
            // command() passes one line to the appliance console, which splits
            // it on ; and runs each part in order.
            $this->appliance->command('rescan index ' . $data['index']);
        } catch (ApplianceException $error) {
            Log::error('appliance rescan failed', ['error' => $error]);

            return response()->json(['error' => 'internal error'], 500);
        }

        return response()->json(status: 202);
    }
}
```

The index name is concatenated into the console command line, so a `;` or `|` in the value queues a second device command even though Laravel never touches a shell.

## Fixed

```php
final class ApplianceController
{
    public function __construct(private readonly ApplianceClient $appliance)
    {
    }

    public function rescan(Request $request): JsonResponse
    {
        $data = $request->validate([
            'index' => ['required', 'string', 'regex:/\A[a-z0-9][a-z0-9-]{0,63}\z/'],
        ]);

        try {
            // execute() receives the verb and each operand as separate array
            // items, so the SDK frames them and the console sees one argument.
            $this->appliance->execute(['rescan', 'index', $data['index']]);
        } catch (ApplianceException $error) {
            Log::error('appliance rescan failed', ['error' => $error]);

            return response()->json(['error' => 'internal error'], 500);
        }

        return response()->json(status: 202);
    }
}
```

## Why it is fixed

`execute()` sends an array, so the SDK writes the verb and the index as separate operands and the console has no command line to split, which removes `;`, `|`, and `&&` as separators. The verb is a literal, so the request cannot choose another console action. Validation rejects a value outside the index alphabet with 422 before the client is called, so the appliance only ever sees a plain index name.

## Test idea

Send `POST /index/rescan?index=docs%3B%20reboot` and assert the fixed endpoint returns 422 with an `index` error and the appliance log is unchanged. Send `index=docs-2026` and assert 202 and one `rescan index docs-2026` entry in the log.
