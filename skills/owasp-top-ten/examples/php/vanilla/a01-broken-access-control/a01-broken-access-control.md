# A01 Vanilla PHP Example: Broken Access Control

## Vulnerable

```php
$orderId = (int) $_GET['id'];

$stmt = $pdo->prepare('SELECT id, user_id, total_cents FROM orders WHERE id = ?');
$stmt->execute([$orderId]);
$order = $stmt->fetch(PDO::FETCH_ASSOC);

if ($order === false) {
    http_response_code(404);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'not found'], JSON_THROW_ON_ERROR);
    exit;
}

header('Content-Type: application/json');
echo json_encode($order, JSON_THROW_ON_ERROR);
```

Any authenticated caller can read any order by changing `id`.

## Fixed

```php
$userId = $_SESSION['user_id'] ?? null;
if (!is_int($userId)) {
    http_response_code(401);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'unauthorized'], JSON_THROW_ON_ERROR);
    exit;
}

$orderId = filter_var($_GET['id'] ?? null, FILTER_VALIDATE_INT);
if ($orderId === false) {
    http_response_code(400);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'invalid id'], JSON_THROW_ON_ERROR);
    exit;
}

$stmt = $pdo->prepare(
    'SELECT id, user_id, total_cents FROM orders WHERE id = ? AND user_id = ?'
);
$stmt->execute([$orderId, $userId]);
$order = $stmt->fetch(PDO::FETCH_ASSOC);

if ($order === false) {
    $logger->warning('order access denied or missing', [
        'order_id' => $orderId,
        'user_id' => $userId,
    ]);
    http_response_code(404);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'not found'], JSON_THROW_ON_ERROR);
    exit;
}

header('Content-Type: application/json');
echo json_encode($order, JSON_THROW_ON_ERROR);
```

## Why it is fixed

The caller comes from the server-side session, not the query string. The query carries the ownership predicate, so another user's row never leaves the database. Missing and foreign rows return the same 404, and the denial is logged for alerting.

## Test idea

Sign in as user A and request an order owned by user B. Expect 404, no order body, and one warning log with `order_id` and `user_id`. Request it as user B and expect 200.
