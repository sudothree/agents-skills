# A05:2025 Injection: CWE-78 Improper Neutralization of Special Elements used in an OS Command

Reference: [CWE-78](../../../../../references/a05-injection/classifications/cwe-78.md)

## Vulnerable

```php
#[Route('/report', methods: ['GET'])]
public function report(Request $request): Response
{
    $q = (string) $request->query->get('q', '');

    Process::fromShellCommandline('report --filter ' . $q)->run();

    return new JsonResponse(['status' => 'ok']);
}
```

## Fixed

```php
#[Route('/report', methods: ['GET'])]
public function report(Request $request, LoggerInterface $logger): Response
{
    $q = (string) $request->query->get('q', '');
    if (strlen($q) > 200) {
        return new JsonResponse(['error' => 'invalid filter'], 400);
    }

    try {
        $process = new Process(['report', '--filter', $q]);
        $process->setTimeout(5);
        $process->mustRun();
    } catch (Throwable $error) {
        $logger->error('report command failed', ['error' => $error]);
        return new JsonResponse(['error' => 'internal error'], 500);
    }

    return new JsonResponse(['output' => $process->getOutput()]);
}
```

## Why it is fixed

`new Process` with an array runs `report` directly with no shell, so `$q` is one literal argument and `;`, `|`, `$(`, and backticks have no interpreter. `fromShellCommandline` hands the assembled string to a shell, so the same characters start a second command. `setTimeout(5)` bounds the run time and `mustRun()` raises on a non-zero exit, which the catch block logs with detail before returning a generic message. The length check rejects oversized input before the process starts.

## Test idea

Send `q = "all; touch /tmp/argv-pwned"` and assert the JSON `output` contains that literal text and `/tmp/argv-pwned` does not exist. Send `q = "$(id)"` and assert the output contains literal `$(id)` and no uid. Send a 300 character filter and assert 400 with no process started.
