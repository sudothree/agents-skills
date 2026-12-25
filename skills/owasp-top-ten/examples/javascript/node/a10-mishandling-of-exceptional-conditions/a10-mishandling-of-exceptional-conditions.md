# A10 Node.js Example: Mishandling of Exceptional Conditions

Reference: [A10 Mishandling of Exceptional Conditions](../../../../references/a10-mishandling-of-exceptional-conditions/a10-mishandling-of-exceptional-conditions.md)

## Vulnerable

The payment route is mounted on an Express app with no error middleware, no request identifier, and no body limit.

```js
// src/app.js
import express from 'express';
import invoices from './routes/invoices.js';

const app = express();
app.use(express.json()); // no size limit
app.use('/invoices', invoices);

export default app;
```

```js
// src/routes/invoices.js
import express from 'express';
import pg from 'pg';

const { Pool } = pg;
const pool = new Pool({ connectionString: process.env.DATABASE_URL });
const router = express.Router();

router.post('/invoices/:id/pay', async (req, res) => {
  const amountCents = Number.parseInt(req.query.amount, 10) || 0;

  let allowed = false;
  switch (req.query.mode) {
    case 'standard':
    case 'installment':
      allowed = true;
      break;
    default:
      allowed = true; // unknown mode fails open
  }
  if (!allowed) {
    return res.status(403).json({ error: 'forbidden' });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query(
      'UPDATE invoices SET paid = true, amount_cents = $1 WHERE id = $2',
      [amountCents, req.params.id],
    );
    client.query('COMMIT').catch(() => {}); // commit error discarded
    res.status(204).end();
  } catch (error) {
    res.status(500).json({ error: error.message, stack: error.stack });
  } finally {
    client.release(); // the open transaction returns to the pool, never rolled back
  }
});

export default router;
```

A missing or malformed `amount` becomes `0`, an unknown `mode` is accepted, the commit error is discarded, a failed update leaves an open transaction, and the client receives the raw driver message and stack.

## Fixed

```js
// src/logger.js
import pino from 'pino';

export const logger = pino({
  redact: ['req.headers.authorization', 'req.headers.cookie'],
});
```

```js
// src/http-errors.js
import { logger } from './logger.js';

export class BadInputError extends Error {}

export class NotFoundError extends Error {}

export function writeError(res, error) {
  let status = 500;
  let message = 'internal error';
  if (error instanceof BadInputError) {
    status = 400;
    message = 'invalid request';
  } else if (error instanceof NotFoundError) {
    status = 404;
    message = 'not found';
  }

  const requestId = res.locals.requestId;
  logger.error({ requestId, status, err: error }, 'request failed');
  res.status(status).json({ error: `${message} (${requestId})` });
}
```

```js
// src/app.js
import express from 'express';
import { randomUUID } from 'node:crypto';
import { logger } from './logger.js';
import invoices from './routes/invoices.js';

const app = express();

app.use((req, res, next) => {
  res.locals.requestId = randomUUID();
  next();
});
app.use(express.json({ limit: '16kb' }));
app.use('/invoices', invoices);

// last-resort handler for anything a route did not catch
app.use((error, req, res, next) => {
  if (res.headersSent) {
    return next(error);
  }
  const requestId = res.locals.requestId;
  logger.error({ requestId, err: error }, 'unhandled request error');
  res.status(500).json({ error: `internal error (${requestId})` });
});

process.on('uncaughtException', (error) => {
  logger.fatal({ err: error }, 'uncaught exception, exiting');
  process.exit(1);
});

export default app;
```

```js
// src/routes/invoices.js
import express from 'express';
import pg from 'pg';
import { BadInputError, NotFoundError, writeError } from '../http-errors.js';
import { logger } from '../logger.js';

const { Pool } = pg;
const pool = new Pool({ connectionString: process.env.DATABASE_URL });
const router = express.Router();
const ALLOWED_MODES = new Set(['standard', 'installment']);

router.post('/invoices/:id/pay', async (req, res) => {
  try {
    const amountCents = Number(req.query.amount);
    if (!/^\d+$/.test(req.params.id)) {
      throw new BadInputError('invalid invoice id');
    }
    if (!Number.isInteger(amountCents) || amountCents <= 0) {
      throw new BadInputError('missing or invalid amount');
    }
    if (!ALLOWED_MODES.has(req.query.mode)) {
      throw new BadInputError('unknown mode');
    }

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const result = await client.query(
        'UPDATE invoices SET paid = true, amount_cents = $1 WHERE id = $2',
        [amountCents, req.params.id],
      );
      if (result.rowCount !== 1) {
        throw new NotFoundError('invoice missing');
      }
      await client.query('COMMIT');
    } catch (error) {
      try {
        await client.query('ROLLBACK');
      } catch (rollbackError) {
        logger.error(
          { requestId: res.locals.requestId, rollbackError },
          'rollback failed',
        );
      }
      throw error;
    } finally {
      client.release();
    }

    res.status(204).end();
  } catch (error) {
    writeError(res, error);
  }
});

export default router;
```

## Why it is fixed

The amount must parse to a positive integer and the mode must be one of the two accepted values, so a missing field or an unknown mode rejects with 400 instead of continuing. Every database step runs inside `try`, the failure path awaits `ROLLBACK` and logs a rollback error with the request ID, and `client.release()` runs in `finally` on every path. The row count is checked, so an update that matched no invoice becomes 404 rather than a 204, and `COMMIT` is awaited so a commit error reaches the handler instead of being discarded. `writeError` logs the driver text and stack server-side and returns a fixed message plus the correlation ID. The Express error middleware is the last-resort recovery for a route that throws, and the process handler logs a fatal record and exits rather than serving further requests with unknown state.

## Test idea

Post to `/invoices/42/pay` with no `amount`, then with `amount=abc`, then with `amount=1200&mode=unknown`. Expect 400 with a body of the form `{"error":"invalid request (<uuid>)"}` for each, one `request failed` log record with that `requestId`, and the invoice still unpaid in the database. Post with `amount=1200&mode=standard` and expect 204 with the row marked paid. Force a failure after the update (revoke the `UPDATE` grant on `invoices`) and expect 500 with `{"error":"internal error (<uuid>)"}`, no `stack` field, no `relation "invoices"` text in the body, the invoice still unpaid, and one `rollback failed` or `request failed` log record carrying the request ID.
