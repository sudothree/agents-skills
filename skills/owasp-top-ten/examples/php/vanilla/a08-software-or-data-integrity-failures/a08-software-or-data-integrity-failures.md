# A08 Vanilla PHP Example: Software or Data Integrity Failures

## Vulnerable

```php
$event = unserialize(file_get_contents('php://input'));

// trusts the deserialized event without a signature or replay check
process_event($event);

http_response_code(200);
```

Any caller can post an arbitrary event, a crafted payload can run code during deserialization, and an old captured request can be replayed.

## Fixed

```php
$contentLength = $_SERVER['CONTENT_LENGTH'] ?? '';
if (ctype_digit($contentLength) && (int) $contentLength > 64 * 1024) {
    http_response_code(400);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'bad request'], JSON_THROW_ON_ERROR);
    exit;
}

$body = file_get_contents('php://input');
if (strlen($body) > 64 * 1024) {
    http_response_code(400);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'bad request'], JSON_THROW_ON_ERROR);
    exit;
}

$timestampHeader = $_SERVER['HTTP_X_TIMESTAMP'] ?? '';
$signatureHex = $_SERVER['HTTP_X_SIGNATURE'] ?? '';
if (!ctype_digit($timestampHeader) || abs(time() - (int) $timestampHeader) > 5 * 60) {
    http_response_code(401);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'stale request'], JSON_THROW_ON_ERROR);
    exit;
}
if (!ctype_xdigit($signatureHex) || strlen($signatureHex) !== 64) {
    http_response_code(401);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'unauthorized'], JSON_THROW_ON_ERROR);
    exit;
}

$expected = hash_hmac(
    'sha256',
    $timestampHeader . '.' . $body,
    $webhookSecret,
    true,
);
if (!hash_equals($expected, hex2bin($signatureHex))) {
    $logger->warning('webhook signature rejected');
    http_response_code(401);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'unauthorized'], JSON_THROW_ON_ERROR);
    exit;
}

try {
    $data = json_decode($body, true, 8, JSON_THROW_ON_ERROR);
} catch (JsonException) {
    $data = null;
}
if (!is_array($data)
    || array_diff(array_keys($data), ['id', 'user_id', 'amount_cents']) !== []
    || !is_string($data['id'] ?? null)
    || !is_string($data['user_id'] ?? null)
    || !is_int($data['amount_cents'] ?? null)
) {
    http_response_code(400);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'bad request'], JSON_THROW_ON_ERROR);
    exit;
}

try {
    process_event([
        'id' => $data['id'],
        'user_id' => $data['user_id'],
        'amount_cents' => $data['amount_cents'],
    ]);
} catch (ProcessException $error) {
    $logger->error('event failed', [
        'event_id' => $data['id'],
        'error' => $error,
    ]);
    http_response_code(500);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'internal error'], JSON_THROW_ON_ERROR);
    exit;
}

http_response_code(202);
```

## Why it is fixed

The signature is checked over the exact body bytes before any parsing, so re-encoding cannot change the signed content. The comparison uses `hash_equals`, and the timestamp bounds replay to a five-minute window. The body is size-limited, `unserialize` is gone, and JSON is decoded into three explicit scalar fields with extra keys rejected. Failures are logged without the signature or secret.

## Test idea

Send a valid signed JSON body and expect 202. Change one byte of the body and expect 401. Send a valid body signed with an old timestamp and expect 401. Send a body larger than the limit and expect 400. Send a crafted serialized payload and expect 400 or 401 without deserialization.
