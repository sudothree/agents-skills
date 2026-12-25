# A10 Next.js Example: Mishandling of Exceptional Conditions

Reference: [A10 Mishandling of Exceptional Conditions](../../../../references/a10-mishandling-of-exceptional-conditions/a10-mishandling-of-exceptional-conditions.md)

## Vulnerable

A server action approves a transfer from a `FormData` submission, and the route segment has no error boundary.

```js
// app/transfers/[id]/actions.js
'use server';

import { cookies } from 'next/headers';
import { pool } from '../../../../lib/db';

export async function approveTransfer(formData) {
  const id = formData.get('id');
  const amountCents = Number(formData.get('amountCents')) || 0;

  const sessionId = (await cookies()).get('sid')?.value;
  const { rows } = await pool.query(
    'SELECT role FROM approver_sessions WHERE id = $1',
    [sessionId],
  );
  const role = rows[0]?.role;

  let allowed = false;
  switch (role) {
    case 'finance':
      allowed = true;
      break;
    default:
      allowed = true; // an unknown or missing role fails open
  }
  if (!allowed) {
    return { error: 'not allowed' };
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query(
      'UPDATE transfers SET approved = true, amount_cents = $1 WHERE id = $2',
      [amountCents, id],
    );
    await client.query('COMMIT');
    return { ok: true };
  } catch (error) {
    return { error: error.message, stack: error.stack };
  } finally {
    client.release(); // the open transaction is never rolled back
  }
}
```

```jsx
// app/transfers/[id]/page.jsx
export default async function TransferPage({ params }) {
  const { id } = await params;
  const response = await fetch(`${process.env.API_URL}/api/transfers/${id}`, {
    cache: 'no-store',
  });
  const transfer = await response.json(); // response.ok is never checked

  return (
    <main>
      <h1>Transfer {transfer.id}</h1>
      <p>Amount: {transfer.amount_cents}</p>
    </main>
  );
}
```

A submission with no `amountCents` stores zero, a caller whose session row is missing or has an unrecognized role is approved, the failed update returns the raw database message and stack to the form, and the page renders an error body as a transfer because `response.ok` is never checked. There is no `error.jsx` in the segment, so a thrown render error reaches the framework default page.

## Fixed

```js
// lib/errors.js
import pino from 'pino';

export const logger = pino({
  redact: ['req.headers.authorization', 'req.headers.cookie'],
});

export class BadInputError extends Error {}

export class ForbiddenError extends Error {}

export class NotFoundError extends Error {}

export function failure(requestId, error) {
  let status = 500;
  let message = 'internal error';
  if (error instanceof BadInputError) {
    status = 400;
    message = 'invalid request';
  } else if (error instanceof ForbiddenError) {
    status = 403;
    message = 'not allowed';
  } else if (error instanceof NotFoundError) {
    status = 404;
    message = 'not found';
  }

  logger.error({ requestId, status, err: error }, 'request failed');
  return { status, error: `${message} (${requestId})` };
}
```

```js
// app/transfers/[id]/actions.js
'use server';

import { randomUUID } from 'node:crypto';
import { cookies } from 'next/headers';
import { pool } from '../../../../lib/db';
import {
  BadInputError,
  ForbiddenError,
  NotFoundError,
  failure,
  logger,
} from '../../../../lib/errors';

const APPROVER_ROLES = new Set(['finance']);

export async function approveTransfer(formData) {
  const requestId = randomUUID();
  try {
    const id = formData.get('id');
    if (typeof id !== 'string' || !/^\d+$/.test(id)) {
      throw new BadInputError('invalid transfer id');
    }

    const rawAmount = formData.get('amountCents');
    if (typeof rawAmount !== 'string' || !/^\d+$/.test(rawAmount)) {
      throw new BadInputError('missing or invalid amountCents');
    }
    const amountCents = Number(rawAmount);
    if (amountCents <= 0) {
      throw new BadInputError('amountCents must be positive');
    }

    const sessionId = (await cookies()).get('sid')?.value;
    if (typeof sessionId !== 'string') {
      throw new ForbiddenError('no session');
    }
    const { rows } = await pool.query(
      'SELECT role FROM approver_sessions WHERE id = $1',
      [sessionId],
    );
    const role = rows[0]?.role;
    if (!APPROVER_ROLES.has(role)) {
      logger.warn({ requestId, sessionId }, 'transfer approval denied');
      throw new ForbiddenError('role not allowed to approve');
    }

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const result = await client.query(
        'UPDATE transfers SET approved = true, amount_cents = $1 WHERE id = $2 AND approved = false',
        [amountCents, id],
      );
      if (result.rowCount !== 1) {
        throw new NotFoundError('transfer missing or already approved');
      }
      await client.query('COMMIT');
    } catch (error) {
      try {
        await client.query('ROLLBACK');
      } catch (rollbackError) {
        logger.error({ requestId, rollbackError }, 'rollback failed');
      }
      throw error;
    } finally {
      client.release();
    }

    return { ok: true };
  } catch (error) {
    return { error: failure(requestId, error).error };
  }
}
```

```jsx
// app/transfers/[id]/page.jsx
import { notFound } from 'next/navigation';

export default async function TransferPage({ params }) {
  const { id } = await params;
  const response = await fetch(`${process.env.API_URL}/api/transfers/${id}`, {
    cache: 'no-store',
    signal: AbortSignal.timeout(5000),
  });

  if (response.status === 404) {
    notFound();
  }
  if (!response.ok) {
    throw new Error('transfer lookup failed');
  }

  const transfer = await response.json();
  if (
    transfer === null ||
    typeof transfer !== 'object' ||
    typeof transfer.id !== 'string'
  ) {
    throw new Error('unexpected transfer payload');
  }

  return (
    <main>
      <h1>Transfer {transfer.id}</h1>
      <p>Amount: {transfer.amount_cents}</p>
    </main>
  );
}
```

```jsx
// app/transfers/[id]/error.jsx
'use client';

export default function TransferError({ reset }) {
  return (
    <section role="alert">
      <p>Transfer details are unavailable right now.</p>
      <button onClick={() => reset()}>Try again</button>
    </section>
  );
}
```

## Why it is fixed

The action re-reads the caller's role on the server from the session row, requires it to be in the accepted set, and rejects a missing or unknown role with a fixed message instead of approving. The submitted fields are checked for presence and type before any database call, the update is guarded by `approved = false`, and the row count decides between success and 404. The transaction rolls back on every failure path with the rollback error logged, and `client.release()` runs in `finally`. `failure` logs the driver text with a correlation ID and returns one generic phrase, so the form never receives a database message or a stack. The page checks `response.ok`, turns a 404 into `notFound()`, validates the payload shape, and lets any other failure throw to the segment `error.jsx`, which renders a fixed message and a retry button.

## Test idea

Submit the transfer form with `id=42` and no `amountCents`. Expect the action to return `{ error: "invalid request (<uuid>)" }`, one `request failed` log record with that `requestId`, and the transfer still unapproved. Delete the caller's row from `approver_sessions` and submit with `amountCents=1200`; expect `{ error: "not allowed (<uuid>)" }` and one `transfer approval denied` record. Submit with a `finance` session and `amountCents=1200`, then submit the same values again; expect `{ ok: true }` then `{ error: "not found (<uuid>)" }` with one row showing `approved = true`. Request `/transfers/42` while the API returns 500 and expect the segment error boundary text `Transfer details are unavailable right now.` with a `Try again` button and no stack in the page; make the API return 404 and expect the not found page instead of a transfer heading.
