# A06 Symfony Example: Insecure Design

## Vulnerable

```php
#[Route('/refunds', methods: ['POST'])]
public function refund(Request $request): Response
{
    $data = $request->toArray();

    // trusts the client and has no limit, idempotency, or state check
    $this->payments->refund(
        (int) $data['order_id'],
        (int) $data['amount_cents'],
    );

    return new Response('', 204);
}
```

A caller can refund any amount repeatedly for an order they may not own.

## Fixed

```php
#[Route('/refunds', methods: ['POST'])]
public function refund(
    Request $request,
    Connection $db,
    RateLimiterFactory $refundLimiter,
    LoggerInterface $logger,
): Response {
    $userId = $request->getSession()->get('user_id');
    if ($userId === null) {
        return new JsonResponse(['error' => 'unauthorized'], 401);
    }

    $idempotencyKey = (string) $request->headers->get('Idempotency-Key', '');
    if ($idempotencyKey === '') {
        return new JsonResponse(['error' => 'idempotency key required'], 400);
    }
    if (!$refundLimiter->create((string) $userId)->consume(1)->isAccepted()) {
        return new JsonResponse(['error' => 'too many requests'], 429);
    }

    try {
        $data = $request->toArray();
    } catch (JsonException) {
        return new JsonResponse(['error' => 'bad request'], 400);
    }
    if (!is_int($data['order_id'] ?? null)) {
        return new JsonResponse(['error' => 'bad request'], 400);
    }

    $order = $db->fetchAssociative(
        "SELECT id, total_cents FROM orders WHERE id = ? AND user_id = ? AND status = 'delivered'",
        [$data['order_id'], $userId],
    );
    if ($order === false) {
        return new JsonResponse(['error' => 'refund not available'], 409);
    }

    try {
        $this->payments->refundOnce(
            (int) $order['id'],
            (int) $order['total_cents'],
            $idempotencyKey,
        );
    } catch (PaymentException $error) {
        $logger->error('refund failed', [
            'order_id' => (int) $order['id'],
            'error' => $error,
        ]);
        return new JsonResponse(['error' => 'refund failed'], 500);
    }

    return new Response('', 204);
}
```

## Why it is fixed

The refund amount comes from the stored order, not the request, so the client chooses only the target order. The design requires ownership, a valid order state, a per-user rate limit, and an idempotency key so retries cannot pay twice. A missing state or unknown precondition returns a conflict instead of continuing.

## Test idea

Post a refund with a larger `amount_cents` and assert the stored amount is used. Post the same `Idempotency-Key` twice and assert one refund. Post for an order owned by another user and assert 409 with no payment call. Exceed the limiter and assert 429.
