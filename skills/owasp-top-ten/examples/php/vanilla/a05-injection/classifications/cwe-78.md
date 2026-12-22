# A05:2025 Injection: CWE-78 Improper Neutralization of Special Elements used in an OS Command

Reference: [CWE-78](../../../../../references/a05-injection/classifications/cwe-78.md)

## Vulnerable

```php
$q = $_GET['q'] ?? '';

$output = shell_exec('report --filter ' . $q);

header('Content-Type: application/json');
echo json_encode(['output' => $output], JSON_THROW_ON_ERROR);
```

## Fixed

```php
$q = $_GET['q'] ?? '';
if (strlen($q) > 200) {
    http_response_code(400);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'invalid filter'], JSON_THROW_ON_ERROR);
    exit;
}

$process = proc_open(
    ['report', '--filter', $q],
    [1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
    $pipes,
);
if (!is_resource($process)) {
    $logger->error('report command failed to start');
    http_response_code(500);
    exit;
}

$output = stream_get_contents($pipes[1]);
$errors = stream_get_contents($pipes[2]);
fclose($pipes[1]);
fclose($pipes[2]);

$status = proc_close($process);
if ($status !== 0) {
    $logger->error('report command failed', ['status' => $status, 'stderr' => $errors]);
    http_response_code(500);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'internal error'], JSON_THROW_ON_ERROR);
    exit;
}

header('Content-Type: application/json');
echo json_encode(['output' => $output], JSON_THROW_ON_ERROR);
```

## Why it is fixed

`proc_open` receives an argument array, so PHP executes `report` directly with no shell in between. Metacharacters such as `;`, `|`, `$(`, and backticks are passed to `report` as literal characters in one argument. `shell_exec` builds a shell string, so the same characters start a second command. The exit status and stderr are checked and logged, the length check rejects oversized input before a process starts, and the client gets a generic message instead of command output on failure.

## Test idea

Send `q = "all; touch /tmp/argv-pwned"` and assert the JSON `output` contains that literal text and `/tmp/argv-pwned` does not exist. Send `q = "$(id)"` and assert the output contains literal `$(id)` and no uid. Send a 300 character filter and assert 400 with no process started.
