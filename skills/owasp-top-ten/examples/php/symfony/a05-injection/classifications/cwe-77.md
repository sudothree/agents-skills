# A05:2025 Injection: CWE-77 Improper Neutralization of Special Elements used in a Command ('Command Injection')

Reference: [CWE-77](../../../../../references/a05-injection/classifications/cwe-77.md)

## Vulnerable

```php
#[Route('/index/rescan', methods: ['POST'])]
public function rescan(
    Request $request,
    ApplianceClient $appliance,
    LoggerInterface $logger,
): JsonResponse {
    $index = (string) $request->query->get('index', '');

    if (preg_match('/\A[a-z0-9][a-z0-9-]{0,63}\z/', $index) !== 1) {
        return new JsonResponse(['error' => 'invalid index'], 400);
    }

    try {
        // command() hands the appliance console a single command line, and the
        // console splits it on ; before running each part.
        $appliance->command('rescan index ' . $index);
    } catch (ApplianceException $error) {
        $logger->error('appliance rescan failed', ['error' => $error]);

        return new JsonResponse(['error' => 'internal error'], 500);
    }

    return new JsonResponse(null, 202);
}
```

The index name is concatenated into the console command line, so `;` or `&&` in the value starts a second device command even though no shell is started on the web server.

## Fixed

```php
#[Route('/index/rescan', methods: ['POST'])]
public function rescan(
    Request $request,
    ApplianceClient $appliance,
    LoggerInterface $logger,
): JsonResponse {
    $index = (string) $request->query->get('index', '');

    if (preg_match('/\A[a-z0-9][a-z0-9-]{0,63}\z/', $index) !== 1) {
        return new JsonResponse(['error' => 'invalid index'], 400);
    }

    try {
        // execute() takes the verb and each operand separately and frames them
        // itself, so the console never parses the value as syntax.
        $appliance->execute(['rescan', 'index', $index]);
    } catch (ApplianceException $error) {
        $logger->error('appliance rescan failed', ['error' => $error]);

        return new JsonResponse(['error' => 'internal error'], 500);
    }

    return new JsonResponse(null, 202);
}
```

## Why it is fixed

`execute()` passes the verb and the index as separate operands, so the console receives a framed command and a `;` inside the value has no boundary to cross. The verb is fixed in the controller, so request input cannot select a different console action. The pattern check rejects anything outside the index alphabet with 400 before the client call, which keeps the device away from values it would read as syntax.

## Test idea

Send `POST /index/rescan?index=docs%3B%20reboot` and assert the fixed controller returns 400 with `{"error":"invalid index"}` and no new appliance log entry. Send `index=docs-2026` and assert 202 and a single `rescan index docs-2026` line in the appliance log.
