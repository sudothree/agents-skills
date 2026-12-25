# A01 Next.js Example: Broken Access Control

Reference: [A01 Broken Access Control](../../../../references/a01-broken-access-control/a01-broken-access-control.md)

## Vulnerable

```js
// app/api/orders/[id]/route.js
import { pool } from '@/lib/db';

export async function GET(request, { params }) {
  const { id } = await params;
  const { rows } = await pool.query(
    'SELECT id, user_id, total_cents, status FROM orders WHERE id = $1',
    [id],
  );

  if (rows.length === 0) {
    return Response.json({ error: 'not found' }, { status: 404 });
  }

  return Response.json(rows[0]);
}
```

Any authenticated caller can read any order by changing the path ID.

## Fixed

```js
// app/api/orders/[id]/route.js
import { pool } from '@/lib/db';
import { logger } from '@/lib/logger';
import { getSessionUserId } from '@/lib/session';

export async function GET(request, { params }) {
  const userId = await getSessionUserId();
  if (userId === null) {
    return Response.json({ error: 'unauthorized' }, { status: 401 });
  }

  const { id } = await params;
  const orderId = Number.parseInt(id, 10);
  if (!Number.isSafeInteger(orderId) || orderId <= 0) {
    return Response.json({ error: 'invalid id' }, { status: 400 });
  }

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
    return Response.json({ error: 'not found' }, { status: 404 });
  }

  return Response.json(rows[0]);
}
```

## Why it is fixed

`getSessionUserId` reads the signed session cookie from `next/headers` in the route handler, so the caller identity is resolved on the server and a `user_id` in the query string or request body has no effect. The ownership predicate is part of the query that loads the row, so another user's order never leaves the database. A missing row and a row owned by a different user return the same 404 body, and `pino` records each denial with `event`, `order_id`, and `user_id` so repeated attempts can be alerted on. A client component that hides an order link is user experience only and is not part of this control.

## Test idea

Seed order 1002 owned by user B. Send `GET /api/orders/1002` with user A's session cookie and expect 404, the body `{"error":"not found"}`, no order fields, and one warn log with `event: "order.read_denied"`, `order_id: 1002`, and A's `user_id`. Send the same request with B's session and expect 200 with the order JSON. Send `GET /api/orders/abc` and expect 400.
