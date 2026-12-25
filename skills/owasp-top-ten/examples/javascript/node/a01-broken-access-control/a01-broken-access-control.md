# A01 Node.js Example: Broken Access Control

Reference: [A01 Broken Access Control](../../../../references/a01-broken-access-control/a01-broken-access-control.md)

## Vulnerable

```js
// src/routes/orders.js
import { Router } from 'express';
import { pool } from '../db.js';

export const ordersRouter = Router();

ordersRouter.get('/orders/:id', async (req, res, next) => {
  try {
    const { rows } = await pool.query(
      'SELECT id, user_id, total_cents, status FROM orders WHERE id = $1',
      [req.params.id],
    );
    if (rows.length === 0) {
      res.status(404).json({ error: 'not found' });
      return;
    }
    res.json(rows[0]);
  } catch (err) {
    next(err);
  }
});
```

Any authenticated caller can read any order by changing the path ID.

## Fixed

```js
// src/routes/orders.js
import { Router } from 'express';
import { pool } from '../db.js';
import { logger } from '../logger.js';
import { requireSession } from '../middleware/require-session.js';

export const ordersRouter = Router();

ordersRouter.get('/orders/:id', requireSession, async (req, res, next) => {
  const orderId = Number.parseInt(req.params.id, 10);
  if (!Number.isSafeInteger(orderId) || orderId <= 0) {
    res.status(400).json({ error: 'invalid id' });
    return;
  }

  const userId = req.session.userId;
  try {
    const { rows } = await pool.query(
      `SELECT id, user_id, total_cents, status
         FROM orders
        WHERE id = $1 AND user_id = $2`,
      [orderId, userId],
    );
    if (rows.length === 0) {
      logger.warn(
        { event: 'order.read_denied', order_id: orderId, user_id: userId },
        'order missing or not owned',
      );
      res.status(404).json({ error: 'not found' });
      return;
    }
    res.json(rows[0]);
  } catch (err) {
    next(err);
  }
});
```

## Why it is fixed

The caller ID comes from `req.session`, which `requireSession` fills from the server-side session store, so a `user_id` in the query string or request body has no effect. The ownership predicate sits in the same query that loads the row, so another user's order never leaves the database. A missing row and a row owned by a different user return the same 404, which keeps the response from confirming that an order ID exists, and each denial is logged with `event`, `order_id`, and `user_id` so repeated attempts can be alerted on.

## Test idea

Seed order 1002 owned by user B. Send `GET /orders/1002` with user A's session cookie and expect 404, the body `{"error":"not found"}`, no order fields, and one warn log with `event: "order.read_denied"`, `order_id: 1002`, and A's `user_id`. Send the same request with B's session and expect 200 with the order JSON. Send `GET /orders/abc` as either user and expect 400.
