# A06 Next.js Example: Insecure Design

Reference: [A06 Insecure Design](../../../../references/a06-insecure-design/a06-insecure-design.md)

## Vulnerable

The approval route handler takes the amount and target status from the request body and writes them to the approval row.

```js
// app/api/approvals/[id]/route.js
import { pool } from '@/lib/db';

export async function POST(request, { params }) {
  const { id } = await params;
  const approvalId = Number(id);
  const { amountCents, status } = await request.json();

  // trusts the browser for the amount and the workflow state
  await pool.query(
    'UPDATE approvals SET amount_cents = $1, status = $2 WHERE id = $3',
    [amountCents, status, approvalId],
  );
  return new Response(null, { status: 204 });
}
```

A caller can change an approval amount, move the approval to any status, and act on an approval that belongs to another approver.

## Fixed

The route handler takes the approver from the server session, enforces a per-user limit and idempotency key, derives the amount from the stored row, and accepts only actions from a transition table.

```js
// app/api/approvals/[id]/route.js
import { cookies } from 'next/headers';
import pino from 'pino';
import { pool } from '@/lib/db';
import { getSessionUser } from '@/lib/session';
import { takeToken } from '@/lib/rate-limit';
import { payments } from '@/lib/payments';

const log = pino({ name: 'approvals' });

const APPROVAL_TRANSITIONS = {
  submitted: { approve: 'approved', reject: 'rejected' },
  approved: { pay: 'paid' },
};

export async function POST(request, { params }) {
  const { id } = await params;
  const approvalId = Number(id);
  if (!Number.isInteger(approvalId)) {
    return Response.json({ error: 'bad request' }, { status: 400 });
  }

  const user = await getSessionUser(await cookies());
  if (!user) {
    return Response.json({ error: 'unauthorized' }, { status: 401 });
  }

  const idempotencyKey = request.headers.get('idempotency-key');
  if (!idempotencyKey) {
    return Response.json({ error: 'idempotency key required' }, { status: 400 });
  }

  if (!(await takeToken(user.id, 'approval', 20))) {
    log.warn({ userId: user.id }, 'approval rate limit exceeded');
    return Response.json({ error: 'too many requests' }, { status: 429 });
  }

  let body;
  try {
    body = await request.json();
  } catch {
    body = null;
  }
  const action = body?.action;
  if (typeof action !== 'string') {
    return Response.json({ error: 'bad request' }, { status: 400 });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    const { rows } = await client.query(
      `SELECT id, status, amount_cents
         FROM approvals
        WHERE id = $1 AND approver_id = $2
        FOR UPDATE`,
      [approvalId, user.id],
    );
    const approval = rows[0];
    if (!approval) {
      await client.query('ROLLBACK');
      return Response.json({ error: 'not found' }, { status: 404 });
    }

    const nextStatus = APPROVAL_TRANSITIONS[approval.status]?.[action];
    if (!nextStatus) {
      await client.query('ROLLBACK');
      return Response.json({ error: 'transition not allowed' }, { status: 409 });
    }

    if (action === 'pay') {
      // the payment uses the stored amount and the idempotency key
      const claimed = await client.query(
        `INSERT INTO approval_payments (approval_id, idempotency_key, amount_cents)
         VALUES ($1, $2, $3)
         ON CONFLICT (idempotency_key) DO NOTHING
         RETURNING id`,
        [approval.id, idempotencyKey, approval.amount_cents],
      );
      if (claimed.rowCount === 0) {
        await client.query('ROLLBACK');
        return Response.json({ error: 'duplicate request' }, { status: 409 });
      }
      await payments.pay(approval.id, approval.amount_cents, idempotencyKey);
    }

    const updated = await client.query(
      'UPDATE approvals SET status = $1 WHERE id = $2 AND status = $3',
      [nextStatus, approval.id, approval.status],
    );
    if (updated.rowCount !== 1) {
      await client.query('ROLLBACK');
      return Response.json({ error: 'transition not allowed' }, { status: 409 });
    }

    await client.query('COMMIT');
    return Response.json(
      { id: approval.id, status: nextStatus },
      { status: 200 },
    );
  } catch (error) {
    await client.query('ROLLBACK');
    log.error({ err: error, approvalId }, 'approval failed');
    return Response.json({ error: 'approval failed' }, { status: 500 });
  } finally {
    client.release();
  }
}
```

## Why it is fixed

The request body carries only an action, so the amount and the next status come from the approval row. The row is loaded with `approver_id = $2` from the session user, so an approval assigned to another approver returns 404. The transition table rejects a skipped step such as paying a `submitted` approval with 409. The idempotency table has a unique key and is written before the payment call, the per-user limiter runs before the database work, and failures are logged with pino.

## Test idea

Send `POST /api/approvals/7` with body `{"action": "pay", "amountCents": 1, "status": "paid"}` for approval 7, which is `submitted` with `amount_cents` 25000 and assigned to the signed-in approver. Expect 409 with the row still `submitted` and no payment row. Send `{"action": "approve"}` and expect 200 with status `approved`; then send `{"action": "pay"}` with an `Idempotency-Key` and expect 200 with status `paid`, one payment of 25000 cents, and one `approval_payments` row. Send the same key on a second approved approval and expect 409 with no second payment. Exceed the limiter and expect 429.
