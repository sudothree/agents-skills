# A08 Laravel Example: Software or Data Integrity Failures

## Vulnerable

```php
Route::post('/webhooks/payments', function (Request $request) {
    $event = unserialize($request->getContent());
    process_event($event);

    return response('', 200);
});
```

Any caller can post an arbitrary event, a crafted payload can run code during deserialization, and an old captured request can be replayed.

## Fixed

```php
Route::post('/webhooks/payments', function (Request $request) {
    $contentLength = (string) $request->header('Content-Length', '');
    if (ctype_digit($contentLength) && (int) $contentLength > 64 * 1024) {
        return response()->json(['error' => 'bad request'], 400);
    }

    $body = $request->getContent();
    if (strlen($body) > 64 * 1024) {
        return response()->json(['error' => 'bad request'], 400);
    }

    $timestampHeader = (string) $request->header('X-Timestamp', '');
    $signatureHex = (string) $request->header('X-Signature', '');
    if (!ctype_digit($timestampHeader) || abs(time() - (int) $timestampHeader) > 5 * 60) {
        return response()->json(['error' => 'stale request'], 401);
    }
    if (!ctype_xdigit($signatureHex) || strlen($signatureHex) !== 64) {
        return response()->json(['error' => 'unauthorized'], 401);
    }

    $secret = config('services.payments.webhook_secret');
    if (!is_string($secret) || $secret === '') {
        Log::error('webhook secret missing');
        return response()->json(['error' => 'internal error'], 500);
    }

    $expected = hash_hmac(
        'sha256',
        $timestampHeader . '.' . $body,
        $secret,
        true,
    );
    if (!hash_equals($expected, hex2bin($signatureHex))) {
        Log::warning('webhook signature rejected');
        return response()->json(['error' => 'unauthorized'], 401);
    }

    try {
        $data = json_decode($body, true, 8, JSON_THROW_ON_ERROR);
    } catch (JsonException) {
        return response()->json(['error' => 'bad request'], 400);
    }
    if (!is_array($data)
        || array_diff(array_keys($data), ['id', 'user_id', 'amount_cents']) !== []
        || !is_string($data['id'] ?? null)
        || !is_string($data['user_id'] ?? null)
        || !is_int($data['amount_cents'] ?? null)
    ) {
        return response()->json(['error' => 'bad request'], 400);
    }

    try {
        process_event($data);
    } catch (ProcessException $error) {
        Log::error('event failed', [
            'event_id' => $data['id'],
            'error' => $error,
        ]);
        return response()->json(['error' => 'internal error'], 500);
    }

    return response('', 202);
});
```

## Why it is fixed

The signature is checked over the exact body bytes before any parsing, so re-encoding cannot change the signed content. The comparison uses `hash_equals`, and the timestamp bounds replay to a five-minute window. The body is size-limited, `unserialize` is gone, and JSON is decoded into three explicit scalar fields with extra keys rejected. The handler also fails closed with a 500 when the webhook secret is missing. Failures are logged without the signature or secret.

## Test idea

Send a valid signed JSON body and expect 202. Change one byte of the body and expect 401. Send a valid body signed with an old timestamp and expect 401. Send a body larger than the limit and expect 400. Send a crafted serialized payload and expect 400 or 401 without deserialization. Unset the webhook secret and expect 500.
