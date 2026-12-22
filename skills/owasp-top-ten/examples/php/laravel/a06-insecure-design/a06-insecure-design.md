# A06 Laravel Example: Insecure Design

## Vulnerable

```php
Route::post('/refunds', function (Request $request) {
    $data = $request->validate([
        'order_id' => 'required|integer',
        'amount_cents' => 'required|integer',
    ]);

    // trusts the client and has no limit, idempotency, or state check
    Payments::refund($data['order_id'], $data['amount_cents']);

    return response('', 204);
});
```

A caller can refund any amount repeatedly for an order they may not own.

## Fixed

```php
Route::post('/refunds', function (Request $request) {
    $user = $request->user();
    if ($user === null) {
        return response()->json(['error' => 'unauthorized'], 401);
    }

    $idempotencyKey = (string) $request->header('Idempotency-Key', '');
    if ($idempotencyKey === '') {
        return response()->json(['error' => 'idempotency key required'], 400);
    }
    $limiterKey = 'refund:' . $user->id;
    if (RateLimiter::tooManyAttempts($limiterKey, 10)) {
        return response()->json(['error' => 'too many requests'], 429);
    }
    RateLimiter::hit($limiterKey, 60);

    $data = $request->validate(['order_id' => 'required|integer']);
    $order = DB::table('orders')
        ->where('id', $data['order_id'])
        ->where('user_id', $user->id)
        ->where('status', 'delivered')
        ->first();

    if ($order === null) {
        return response()->json(['error' => 'refund not available'], 409);
    }

    try {
        Payments::refundOnce($order->id, $order->total_cents, $idempotencyKey);
    } catch (PaymentException $error) {
        Log::error('refund failed', [
            'order_id' => $order->id,
            'error' => $error,
        ]);
        return response()->json(['error' => 'refund failed'], 500);
    }

    return response('', 204);
});
```

## Why it is fixed

The refund amount comes from the stored order, not the request, so the client chooses only the target order. The design requires ownership, a valid order state, a per-user rate limit, and an idempotency key so retries cannot pay twice. A missing state or unknown precondition returns a conflict instead of continuing.

## Test idea

Post a refund with a larger `amount_cents` and assert the stored amount is used. Post the same `Idempotency-Key` twice and assert one refund. Post for an order owned by another user and assert 409 with no payment call. Exceed the limiter and assert 429.
