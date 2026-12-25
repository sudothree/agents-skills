# A08 Next.js Example: Software or Data Integrity Failures

Reference: [A08 Software or Data Integrity Failures](../../../../references/a08-software-or-data-integrity-failures/a08-software-or-data-integrity-failures.md)

## Vulnerable

The route handler decodes the webhook body with `request.json()`, hands the untyped object to `processPaymentEvent`, and checks neither a signature nor a timestamp.

```js
// app/api/webhooks/payments/route.js
import { processPaymentEvent } from '@/lib/payments';

export async function POST(request) {
  const event = await request.json();
  await processPaymentEvent(event);
  return Response.json({ received: true });
}
```

Any caller can post an arbitrary event, a captured request can be replayed, and fields the code did not expect flow into `processPaymentEvent`.

## Fixed

```js
// app/api/webhooks/payments/route.js
import crypto from 'node:crypto';
import { logger } from '@/lib/logger';
import { parsePaymentEvent, processPaymentEvent } from '@/lib/payments';

export const runtime = 'nodejs';

const MAX_BODY_BYTES = 64 * 1024;
const MAX_SKEW_SECONDS = 300;

function signatureIsValid(rawBody, timestamp, signatureHex) {
  const expected = crypto
    .createHmac('sha256', process.env.WEBHOOK_SIGNING_SECRET)
    .update(`${timestamp}.`)
    .update(rawBody)
    .digest();
  const received = Buffer.from(signatureHex, 'hex');
  if (received.length !== expected.length) {
    return false;
  }
  return crypto.timingSafeEqual(received, expected);
}

export async function POST(request) {
  const declaredLength = request.headers.get('content-length') ?? '';
  if (!/^\d+$/.test(declaredLength) || Number(declaredLength) > MAX_BODY_BYTES) {
    logger.warn('webhook body size rejected');
    return Response.json({ error: 'payload too large' }, { status: 413 });
  }

  const rawBody = Buffer.from(await request.arrayBuffer());
  if (rawBody.length === 0 || rawBody.length > MAX_BODY_BYTES) {
    logger.warn('webhook body size rejected');
    return Response.json({ error: 'payload too large' }, { status: 413 });
  }

  const timestamp = request.headers.get('x-timestamp') ?? '';
  const signature = request.headers.get('x-signature') ?? '';

  if (!/^\d{1,12}$/.test(timestamp)) {
    logger.warn('webhook timestamp rejected');
    return Response.json({ error: 'unauthorized' }, { status: 401 });
  }
  if (Math.abs(Date.now() / 1000 - Number(timestamp)) > MAX_SKEW_SECONDS) {
    logger.warn('webhook timestamp outside window');
    return Response.json({ error: 'stale request' }, { status: 401 });
  }
  if (!/^[0-9a-f]{64}$/i.test(signature) || !signatureIsValid(rawBody, timestamp, signature)) {
    logger.warn('webhook signature rejected');
    return Response.json({ error: 'unauthorized' }, { status: 401 });
  }

  let event;
  try {
    event = parsePaymentEvent(JSON.parse(rawBody.toString('utf8')));
  } catch {
    event = null;
  }
  if (event === null) {
    logger.warn('webhook payload rejected');
    return Response.json({ error: 'bad request' }, { status: 400 });
  }

  try {
    await processPaymentEvent(event);
  } catch (error) {
    logger.error({ eventId: event.id, error }, 'webhook processing failed');
    return Response.json({ error: 'internal error' }, { status: 500 });
  }

  return Response.json({ received: true }, { status: 202 });
}
```

```js
// lib/payments.js
const ALLOWED_KEYS = new Set(['id', 'user_id', 'amount_cents']);

export function parsePaymentEvent(value) {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return null;
  }
  if (Object.keys(value).some((key) => !ALLOWED_KEYS.has(key))) {
    return null;
  }

  const { id, user_id: userId, amount_cents: amountCents } = value;
  if (typeof id !== 'string' || id.length === 0 || id.length > 64) {
    return null;
  }
  if (typeof userId !== 'string' || userId.length === 0 || userId.length > 64) {
    return null;
  }
  if (!Number.isInteger(amountCents) || amountCents <= 0 || amountCents > 1_000_000) {
    return null;
  }

  return { id, userId, amountCents };
}
```

## Why it is fixed

A route handler receives the request body unparsed, so `request.arrayBuffer()` gives the exact bytes that arrived and the HMAC is computed over the timestamp and those bytes before any JSON is decoded. The digest is compared with `crypto.timingSafeEqual`, so the comparison takes the same time for equal-length buffers. The declared length is checked before the body is buffered and the buffered byte count is checked again, so both a large `Content-Length` and a chunked request over 64 KiB are refused with 413. A missing or malformed timestamp, a timestamp more than five minutes from the server clock, and a missing, malformed, or wrong signature each return 401 with a log line that carries no signature and no secret. The body is only parsed after the signature passes, and `parsePaymentEvent` keeps three scalar fields and rejects unknown keys, so nothing the caller invented reaches `processPaymentEvent`.

## Test idea

Sign a body with `crypto.createHmac('sha256', secret).update(`${timestamp}.${body}`).digest('hex')`, `POST` it to `/api/webhooks/payments` with `X-Timestamp` and `X-Signature` headers, and expect 202 with `{"received":true}` and one `payment` row in `pg`. Change one byte of the body and keep the signature and expect 401 with `{"error":"unauthorized"}` and a `webhook signature rejected` log line. Send a valid signature with a timestamp ten minutes old and expect 401 with `{"error":"stale request"}`. Send a 100 KiB body and expect 413. Send a validly signed body that adds `"priority":1` and expect 400 with `{"error":"bad request"}`.
