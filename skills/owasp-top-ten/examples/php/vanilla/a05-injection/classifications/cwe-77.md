# A05:2025 Injection: CWE-77 Improper Neutralization of Special Elements used in a Command ('Command Injection')

Reference: [CWE-77](../../../../../references/a05-injection/classifications/cwe-77.md)

## Vulnerable

```php
$index = $_GET['index'] ?? '';

if (preg_match('/\A[a-z0-9][a-z0-9-]{0,63}\z/', $index) !== 1) {
    http_response_code(400);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'invalid index'], JSON_THROW_ON_ERROR);
    exit;
}

try {
    // command() hands the appliance console one command line, and the console
    // splits it on ; before running each part.
    $appliance->command('rescan index ' . $index);
} catch (ApplianceException $error) {
    $logger->error('appliance rescan failed', ['error' => $error]);
    http_response_code(500);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'internal error'], JSON_THROW_ON_ERROR);
    exit;
}

http_response_code(202);
```

The index name is concatenated into the console command line, so `;` or `|` in the value queues a second device command even though the application runs no shell.

## Fixed

```php
$index = $_GET['index'] ?? '';

if (preg_match('/\A[a-z0-9][a-z0-9-]{0,63}\z/', $index) !== 1) {
    http_response_code(400);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'invalid index'], JSON_THROW_ON_ERROR);
    exit;
}

try {
    // execute() takes the verb and each operand separately and the SDK frames
    // them itself, so the console never parses the value as syntax.
    $appliance->execute(['rescan', 'index', $index]);
} catch (ApplianceException $error) {
    $logger->error('appliance rescan failed', ['error' => $error]);
    http_response_code(500);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'internal error'], JSON_THROW_ON_ERROR);
    exit;
}

http_response_code(202);
```

## Why it is fixed

`execute()` sends an array, so the SDK writes the verb and the index as separate operands and the console has no string to split on `;`, `|`, or `&&`. The verb is a literal in the application, so the request cannot select another console command. The format check runs first and returns 400 with `invalid index` for any value outside the index alphabet, so a separator never leaves the process.

## Test idea

Request `/rescan?index=docs%3B%20purge` and assert the fixed script returns 400 with `{"error":"invalid index"}` and the appliance log contains no new command. Request `/rescan?index=docs-2026` and assert 202 and a single `rescan index docs-2026` line in the appliance log.
