# A06 Vanilla PHP Example: Insecure Design

## Vulnerable

```php
$data = json_decode(file_get_contents('php://input'), true, 8, JSON_THROW_ON_ERROR);

// trusts the client and has no limit, idempotency, or state check
$payments->refund(
    (int) $data['order_id'],
    (int) $data['amount_cents'],
);

http_response_code(204);
```

A caller can refund any amount repeatedly for an order they may not own.

## Fixed

```php
$userId = $_SESSION['user_id'] ?? null;
if (!is_int($userId)) {
    http_response_code(401);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'unauthorized'], JSON_THROW_ON_ERROR);
    exit;
}

$idempotencyKey = $_SERVER['HTTP_IDEMPOTENCY_KEY'] ?? '';
if ($idempotencyKey === '') {
    http_response_code(400);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'idempotency key required'], JSON_THROW_ON_ERROR);
    exit;
}

if (!$refundLimiter->allow($userId)) {
    http_response_code(429);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'too many requests'], JSON_THROW_ON_ERROR);
    exit;
}

try {
    $data = json_decode(file_get_contents('php://input'), true, 8, JSON_THROW_ON_ERROR);
} catch (JsonException) {
    $data = null;
}
if (!is_array($data) || !is_int($data['order_id'] ?? null)) {
    http_response_code(400);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'bad request'], JSON_THROW_ON_ERROR);
    exit;
}

$stmt = $pdo->prepare(
    "SELECT id, total_cents FROM orders WHERE id = ? AND user_id = ? AND status = 'delivered'"
);
$stmt->execute([$data['order_id'], $userId]);
$order = $stmt->fetch(PDO::FETCH_ASSOC);

if ($order === false) {
    http_response_code(409);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'refund not available'], JSON_THROW_ON_ERROR);
    exit;
}

try {
    $payments->refundOnce((int) $order['id'], (int) $order['total_cents'], $idempotencyKey);
} catch (PaymentException $error) {
    $logger->error('refund failed', [
        'order_id' => (int) $order['id'],
        'error' => $error,
    ]);
    http_response_code(500);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'refund failed'], JSON_THROW_ON_ERROR);
    exit;
}

http_response_code(204);
```

## Why it is fixed

The refund amount comes from the stored order, not the request, so the client chooses only the target order. The design requires ownership, a valid order state, a per-user rate limit, and an idempotency key so retries cannot pay twice. A missing state or unknown precondition returns a conflict instead of continuing.

## Test idea

Post a refund with a larger `amount_cents` and assert the stored amount is used. Post the same `Idempotency-Key` twice and assert one refund. Post for an order owned by another user and assert 409 with no payment call. Exceed the limiter and assert 429.
