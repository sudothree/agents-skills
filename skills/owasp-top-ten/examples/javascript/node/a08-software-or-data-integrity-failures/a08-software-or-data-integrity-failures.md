# A08 Node.js Example: Software or Data Integrity Failures

Reference: [A08 Software or Data Integrity Failures](../../../../references/a08-software-or-data-integrity-failures/a08-software-or-data-integrity-failures.md)

## Vulnerable

The payments webhook decodes the body with `express.json()`, passes the parsed object straight to `processEvent`, and has no signature or timestamp check.

```js
// src/app.js
import express from 'express';
import pino from 'pino';
import { processEvent } from './events.js';

const logger = pino();
const app = express();

app.post('/webhooks/payments', express.json({ limit: '8mb' }), async (req, res) => {
  try {
    await processEvent(req.body);
    res.status(200).json({ received: true });
  } catch (error) {
    logger.error({ error }, 'webhook failed');
    res.status(500).json({ error: 'internal error' });
  }
});

app.listen(3000);
```

Any caller can post an arbitrary event, the parsed body is an untyped map with no field allowlist, and a captured request can be replayed.

## Fixed

```js
// src/app.js
import crypto from 'node:crypto';
import express from 'express';
import pino from 'pino';
import { env } from './config.js';
import { parsePaymentEvent, processEvent } from './events.js';

const logger = pino();
const app = express();

const MAX_BODY_BYTES = 64 * 1024;
const MAX_SKEW_SECONDS = 300;

function signatureIsValid(rawBody, timestamp, signatureHex) {
  const expected = crypto
    .createHmac('sha256', env.webhookSigningSecret)
    .update(`${timestamp}.`)
    .update(rawBody)
    .digest();
  const received = Buffer.from(signatureHex, 'hex');
  if (received.length !== expected.length) {
    return false;
  }
  return crypto.timingSafeEqual(received, expected);
}

app.post(
  '/webhooks/payments',
  express.raw({ type: 'application/json', limit: MAX_BODY_BYTES }),
  async (req, res) => {
    const rawBody = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
    const timestamp = req.get('x-timestamp') ?? '';
    const signature = req.get('x-signature') ?? '';

    if (!/^\d{1,12}$/.test(timestamp)) {
      logger.warn('webhook timestamp rejected');
      res.status(401).json({ error: 'unauthorized' });
      return;
    }
    if (Math.abs(Date.now() / 1000 - Number(timestamp)) > MAX_SKEW_SECONDS) {
      logger.warn('webhook timestamp outside window');
      res.status(401).json({ error: 'stale request' });
      return;
    }
    if (!/^[0-9a-f]{64}$/i.test(signature) || !signatureIsValid(rawBody, timestamp, signature)) {
      logger.warn('webhook signature rejected');
      res.status(401).json({ error: 'unauthorized' });
      return;
    }

    let event;
    try {
      event = parsePaymentEvent(JSON.parse(rawBody.toString('utf8')));
    } catch {
      event = null;
    }
    if (event === null) {
      logger.warn('webhook payload rejected');
      res.status(400).json({ error: 'bad request' });
      return;
    }

    try {
      await processEvent(event);
    } catch (error) {
      logger.error({ eventId: event.id, error }, 'webhook processing failed');
      res.status(500).json({ error: 'internal error' });
      return;
    }
    res.status(202).json({ received: true });
  },
);

app.listen(3000);
```

```js
// src/events.js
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

The HMAC is computed over the timestamp and the exact body bytes that arrived, because `express.raw` hands the handler a `Buffer` instead of a parsed object, so no decode and re-serialize step can change the signed content. The digest is compared with `crypto.timingSafeEqual`, which returns in constant time for equal-length buffers. A missing or malformed timestamp, a timestamp more than five minutes from the server clock, and a missing, malformed, or wrong signature are each rejected with 401 before the body is parsed, and the reason is logged without the signature or the secret. The body is capped at 64 KiB by the raw parser, so a larger request is refused with 413 before the handler runs, and `parsePaymentEvent` accepts only the three known fields with the expected types and rejects extra keys, so attacker-chosen fields never reach `processEvent`.

## Test idea

Sign a body with `crypto.createHmac('sha256', secret).update(`${timestamp}.${body}`).digest('hex')`, send it with `X-Timestamp` and `X-Signature` headers to `POST /webhooks/payments`, and expect 202 with `{"received":true}` and one `payment` row. Send the same body with one byte changed and the original signature and expect 401 with `{"error":"unauthorized"}` and a `webhook signature rejected` log line. Send a valid signature with a timestamp ten minutes old and expect 401 with `{"error":"stale request"}`. Send a 100 KiB body and expect 413. Send a validly signed body with an extra `"priority":1` field and expect 400 with `{"error":"bad request"}`.
