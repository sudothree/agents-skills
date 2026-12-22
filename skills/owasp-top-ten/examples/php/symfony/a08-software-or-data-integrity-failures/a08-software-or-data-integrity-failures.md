# A08 Symfony Example: Software or Data Integrity Failures

## Vulnerable

```php
#[Route('/webhooks/payments', methods: ['POST'])]
public function webhook(Request $request): Response
{
    $event = unserialize($request->getContent());
    $this->processor->process($event);

    return new Response('', 200);
}
```

Any caller can post an arbitrary event, a crafted payload can run code during deserialization, and an old captured request can be replayed.

## Fixed

```php
#[Route('/webhooks/payments', methods: ['POST'])]
public function webhook(
    Request $request,
    LoggerInterface $logger,
    #[Autowire('%env(PAYMENTS_WEBHOOK_SECRET)%')]
    string $webhookSecret,
): Response {
    $contentLength = (string) $request->headers->get('Content-Length', '');
    if (ctype_digit($contentLength) && (int) $contentLength > 64 * 1024) {
        return new JsonResponse(['error' => 'bad request'], 400);
    }

    $body = $request->getContent();
    if (strlen($body) > 64 * 1024) {
        return new JsonResponse(['error' => 'bad request'], 400);
    }

    $timestampHeader = (string) $request->headers->get('X-Timestamp', '');
    $signatureHex = (string) $request->headers->get('X-Signature', '');
    if (!ctype_digit($timestampHeader) || abs(time() - (int) $timestampHeader) > 5 * 60) {
        return new JsonResponse(['error' => 'stale request'], 401);
    }
    if (!ctype_xdigit($signatureHex) || strlen($signatureHex) !== 64) {
        return new JsonResponse(['error' => 'unauthorized'], 401);
    }

    $expected = hash_hmac('sha256', $timestampHeader . '.' . $body, $webhookSecret, true);
    if (!hash_equals($expected, hex2bin($signatureHex))) {
        $logger->warning('webhook signature rejected');
        return new JsonResponse(['error' => 'unauthorized'], 401);
    }

    try {
        $data = json_decode($body, true, 8, JSON_THROW_ON_ERROR);
    } catch (JsonException) {
        return new JsonResponse(['error' => 'bad request'], 400);
    }
    if (!is_array($data)
        || array_diff(array_keys($data), ['id', 'user_id', 'amount_cents']) !== []
        || !is_string($data['id'] ?? null)
        || !is_string($data['user_id'] ?? null)
        || !is_int($data['amount_cents'] ?? null)
    ) {
        return new JsonResponse(['error' => 'bad request'], 400);
    }

    try {
        $this->processor->process(new WebhookEvent(
            $data['id'],
            $data['user_id'],
            $data['amount_cents'],
        ));
    } catch (ProcessException $error) {
        $logger->error('event failed', [
            'event_id' => $data['id'],
            'error' => $error,
        ]);
        return new JsonResponse(['error' => 'internal error'], 500);
    }

    return new Response('', 202);
}
```

## Why it is fixed

The signature is checked over the exact body bytes before any parsing, so re-encoding cannot change the signed content. The comparison uses `hash_equals`, and the timestamp bounds replay to a five-minute window. The body is size-limited, `unserialize` is gone, and JSON is decoded into three explicit scalar fields with extra keys rejected before constructing a narrow event object. Failures are logged without the signature or secret.

## Test idea

Send a valid signed JSON body and expect 202. Change one byte of the body and expect 401. Send a valid body signed with an old timestamp and expect 401. Send a body larger than the limit and expect 400. Send a crafted serialized payload and expect 400 or 401 without deserialization.
