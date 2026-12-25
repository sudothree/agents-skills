# A06 Node.js Example: Insecure Design

Reference: [A06 Insecure Design](../../../../references/a06-insecure-design/a06-insecure-design.md)

## Vulnerable

The refund route takes the amount and the next status from the request, saves the status directly, and has no ownership check, rate limit, or idempotency key.

```js
import { Router } from 'express';
import { pool } from '../db.js';
import { payments } from '../payments.js';

const router = Router();

router.post('/refunds', async (req, res) => {
  const { orderId, amountCents, status } = req.body;

  // trusts the client for the amount and the next status
  await pool.query(
    'UPDATE orders SET status = $1 WHERE id = $2',
    [status, orderId],
  );
  await payments.refund(orderId, amountCents);
  return res.status(204).end();
});

export default router;
```

A caller can refund any amount repeatedly for an order they may not own and move the order to any status.

## Fixed

The server reads the order and its amount, enforces ownership and a per-user limit, requires an idempotency key, and follows a fixed transition table.

```js
import { Router } from 'express';
import pino from 'pino';
import { pool } from '../db.js';
import { payments } from '../payments.js';
import { refundLimiter } from '../limits.js';

const router = Router();
const log = pino({ name: 'refunds' });

const REFUND_TRANSITIONS = {
  delivered: { refund: 'refunded' },
};

router.post('/refunds', async (req, res) => {
  const userId = req.session?.userId;
  if (!userId) {
    return res.status(401).json({ error: 'unauthorized' });
  }

  const idempotencyKey = req.get('Idempotency-Key');
  if (!idempotencyKey) {
    return res.status(400).json({ error: 'idempotency key required' });
  }

  if (!(await refundLimiter.allow(userId))) {
    return res.status(429).json({ error: 'too many requests' });
  }

  const orderId = Number(req.body?.orderId);
  const action = req.body?.action;
  if (!Number.isInteger(orderId) || action !== 'refund') {
    return res.status(400).json({ error: 'bad request' });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    const prior = await client.query(
      'SELECT id FROM refunds WHERE idempotency_key = $1 AND user_id = $2',
      [idempotencyKey, userId],
    );
    if (prior.rowCount > 0) {
      await client.query('COMMIT');
      return res.status(204).end();
    }

    const { rows } = await client.query(
      `SELECT id, status, total_cents
         FROM orders
        WHERE id = $1 AND user_id = $2
        FOR UPDATE`,
      [orderId, userId],
    );
    const order = rows[0];
    if (!order) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'not found' });
    }

    const nextStatus = REFUND_TRANSITIONS[order.status]?.[action];
    if (!nextStatus) {
      await client.query('ROLLBACK');
      return res.status(409).json({ error: 'transition not allowed' });
    }

    // the amount comes from the stored order, not the request body
    await client.query(
      `INSERT INTO refunds (order_id, user_id, amount_cents, idempotency_key)
       VALUES ($1, $2, $3, $4)`,
      [order.id, userId, order.total_cents, idempotencyKey],
    );
    await payments.refund(order.id, order.total_cents, idempotencyKey);

    const updated = await client.query(
      'UPDATE orders SET status = $1 WHERE id = $2 AND status = $3',
      [nextStatus, order.id, order.status],
    );
    if (updated.rowCount !== 1) {
      await client.query('ROLLBACK');
      return res.status(409).json({ error: 'transition not allowed' });
    }

    await client.query('COMMIT');
    return res.status(204).end();
  } catch (error) {
    await client.query('ROLLBACK');
    if (error.code === '23505') {
      return res.status(409).json({ error: 'duplicate request' });
    }
    log.error({ err: error, orderId }, 'refund failed');
    return res.status(500).json({ error: 'refund failed' });
  } finally {
    client.release();
  }
});

export default router;
```

## Why it is fixed

The request body carries only `orderId` and an action, so the amount and target status come from the order row instead of the client. The query loads the order by id and owner, so another user's order returns 404 before any payment call. The action is resolved through a fixed transition table keyed by the current status, and the update predicate repeats the current status so a skipped or repeated step returns 409. The per-user limiter runs before the transaction, the idempotency key is checked and stored with a unique constraint, and repeated failures are logged with pino.

## Test idea

Post `{"orderId": 12, "action": "refund", "amountCents": 1, "status": "refunded"}` as the owner of order 12, which is `delivered` with `total_cents` 25000, and with an `Idempotency-Key` header. Assert 204, one refund row with `amount_cents` 25000, and the order status `refunded`. Repeat the same request with the same `Idempotency-Key` and assert 204 with still one refund row. Post the body for an order owned by another user and expect 404 with no payment call. Post `{"orderId": 12, "action": "refund"}` for an already refunded order and expect 409. Exceed the limiter and expect 429.
