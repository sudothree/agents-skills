# A01 Symfony Example: Broken Access Control

## Vulnerable

```php
final class OrderController extends AbstractController
{
    public function show(int $orderId, Connection $db): JsonResponse
    {
        $order = $db->fetchAssociative(
            'SELECT id, user_id, total_cents FROM orders WHERE id = ?',
            [$orderId],
        );

        if ($order === false) {
            return new JsonResponse(['error' => 'not found'], 404);
        }

        return new JsonResponse($order);
    }
}
```

Any authenticated caller can read any order by changing `orderId`.

## Fixed

```php
final class OrderController extends AbstractController
{
    public function show(int $orderId, Connection $db, LoggerInterface $logger): JsonResponse
    {
        $user = $this->getUser();
        if ($user === null) {
            return new JsonResponse(['error' => 'unauthorized'], 401);
        }

        $userId = $user->getId();
        $order = $db->fetchAssociative(
            'SELECT id, user_id, total_cents FROM orders WHERE id = ? AND user_id = ?',
            [$orderId, $userId],
        );

        if ($order === false) {
            $logger->warning('order access denied or missing', [
                'order_id' => $orderId,
                'user_id' => $userId,
            ]);
            return new JsonResponse(['error' => 'not found'], 404);
        }

        return new JsonResponse($order);
    }
}
```

## Why it is fixed

The caller comes from Symfony's authenticated token, not the route parameter. The Doctrine DBAL query carries the ownership predicate, so another user's row never leaves the database. Missing and foreign rows produce the same 404, and the denial is logged for alerting.

## Test idea

Use `KernelBrowser` as user A to request an order owned by user B. Expect 404, no order body, and one warning log with `order_id` and `user_id`. Request it as user B and expect 200.
