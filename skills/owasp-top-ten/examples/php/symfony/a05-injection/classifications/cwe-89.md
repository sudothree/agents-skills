# A05:2025 Injection: CWE-89 Improper Neutralization of Special Elements used in an SQL Command

Reference: [CWE-89](../../../../../references/a05-injection/classifications/cwe-89.md)

## Vulnerable

```php
#[Route('/orders', methods: ['GET'])]
public function orders(Request $request, Connection $db): JsonResponse
{
    $status = (string) $request->query->get('status', 'open');

    $rows = $db->fetchAllAssociative(
        "SELECT id, total FROM orders WHERE status = '" . $status . "'"
    );

    return new JsonResponse(['rows' => $rows]);
}
```

## Fixed

```php
#[Route('/orders', methods: ['GET'])]
public function orders(
    Request $request,
    Connection $db,
    LoggerInterface $logger,
): JsonResponse {
    $status = (string) $request->query->get('status', 'open');

    try {
        $rows = $db->fetchAllAssociative(
            'SELECT id, total FROM orders WHERE status = ?',
            [$status],
        );
    } catch (Throwable $error) {
        $logger->error('order lookup failed', ['error' => $error]);
        return new JsonResponse(['error' => 'internal error'], 500);
    }

    return new JsonResponse(['rows' => $rows]);
}
```

## Why it is fixed

`fetchAllAssociative` with a `?` placeholder binds `$status` as a parameter, so the driver sends the value outside the statement text and a quote or comment in it stays data. The vulnerable version concatenates the value, so `open' OR '1'='1` turns the predicate into a tautology that returns every order. The parameter array is the only place the request value appears, so no SQL text is built from input. The catch block logs detail and returns a generic message, so driver errors stay out of the response.

## Test idea

Send `status = open' OR '1'='1` and assert an empty `rows` array and no SQL error in the body. Send `status = open'; DROP TABLE orders; --` and assert the table still exists and the response is 200 with zero rows. Send `status = open` and assert only open orders are returned.
