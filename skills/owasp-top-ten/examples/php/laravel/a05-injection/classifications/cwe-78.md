# A05:2025 Injection: CWE-78 Improper Neutralization of Special Elements used in an OS Command

Reference: [CWE-78](../../../../../references/a05-injection/classifications/cwe-78.md)

## Vulnerable

```php
Route::get('/report', function (Request $request) {
    $q = (string) $request->query('q', '');

    Process::run('report --filter ' . $q);

    return response()->json(['status' => 'ok']);
});
```

## Fixed

```php
Route::get('/report', function (Request $request) {
    $q = (string) $request->query('q', '');
    if (strlen($q) > 200) {
        return response()->json(['error' => 'invalid filter'], 400);
    }

    try {
        $result = Process::timeout(5)->run(['report', '--filter', $q]);
        if ($result->failed()) {
            throw new RuntimeException('command failed');
        }
    } catch (Throwable $error) {
        Log::error('report command failed', ['error' => $error]);
        return response()->json(['error' => 'internal error'], 500);
    }

    return response()->json(['output' => $result->output()]);
});
```

## Why it is fixed

`Process::run` receives an array, so the command runs without a shell and `$q` becomes one literal argument. A string argument is executed through a shell, so `;`, `|`, `$(`, and backticks in the filter start extra commands. `timeout(5)` bounds the run time, `failed()` checks the exit status, and the catch block logs detail while the client receives a generic message. The length check rejects oversized input before a process starts.

## Test idea

Send `q = "all; touch /tmp/argv-pwned"` and assert the JSON `output` contains that literal text and `/tmp/argv-pwned` is absent. Send `q = "$(id)"` and assert the output contains literal `$(id)` and no uid. Send a 300 character filter and assert 400 with no process created.
