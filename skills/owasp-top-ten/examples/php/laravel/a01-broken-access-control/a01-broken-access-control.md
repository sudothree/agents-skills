# A01 Laravel Example: Broken Access Control

## Vulnerable

```php
Route::get('/orders/{orderId}', function (int $orderId) {
    $order = DB::selectOne(
        'SELECT id, user_id, total_cents FROM orders WHERE id = ?',
        [$orderId],
    );

    if ($order === null) {
        return response()->json(['error' => 'not found'], 404);
    }

    return response()->json($order);
});
```

Any authenticated caller can read any order by changing `orderId`.

## Fixed

```php
Route::get('/orders/{orderId}', function (Request $request, int $orderId) {
    $user = $request->user();
    if ($user === null) {
        return response()->json(['error' => 'unauthorized'], 401);
    }

    $userId = $user->id;
    $order = DB::selectOne(
        'SELECT id, user_id, total_cents FROM orders WHERE id = ? AND user_id = ?',
        [$orderId, $userId],
    );

    if ($order === null) {
        Log::warning('order access denied or missing', [
            'order_id' => $orderId,
            'user_id' => $userId,
        ]);
        return response()->json(['error' => 'not found'], 404);
    }

    return response()->json($order);
});
```

## Why it is fixed

The caller comes from the authenticated session, not the route parameter. The query itself carries the ownership predicate, so another user's row never leaves the database. Missing and foreign rows produce the same 404, and the denial is logged for alerting.

## Test idea

Act as user A and request an order owned by user B. Expect 404, no order body, and one warning log with `order_id` and `user_id`. Request it as user B and expect 200.
