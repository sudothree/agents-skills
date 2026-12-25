# A05:2025 Injection: CWE-89 Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')

Reference: [CWE-89](../../../../../references/a05-injection/classifications/cwe-89.md)

## Vulnerable

```js
import express from 'express';
import pg from 'pg';
import pino from 'pino';

const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const logger = pino({ name: 'orders' });
const router = express.Router();

router.get('/orders', async (req, res) => {
  const status = String(req.query.status ?? 'open');
  const sort = String(req.query.sort ?? 'id');

  const { rows } = await pool.query(
    "SELECT id, total FROM orders WHERE status = '" + status + "' ORDER BY " + sort,
  );
  res.json(rows);
});
```

Both the `status` value and the `ORDER BY` fragment are concatenated into the statement, so a quote rewrites the predicate and a sort value adds clauses.

## Fixed

```js
import express from 'express';
import pg from 'pg';
import pino from 'pino';

const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const logger = pino({ name: 'orders' });
const router = express.Router();

const orderSort = new Map([
  ['id', 'id'],
  ['total', 'total'],
]);

router.get('/orders', async (req, res) => {
  const status = String(req.query.status ?? 'open');
  const column = orderSort.get(String(req.query.sort ?? 'id'));
  if (!column) {
    return res.status(400).json({ error: 'invalid sort' });
  }

  try {
    const { rows } = await pool.query(
      `SELECT id, total FROM orders WHERE status = $1 ORDER BY ${column}`,
      [status],
    );
    res.json(rows);
  } catch (error) {
    logger.error({ err: error }, 'order lookup failed');
    res.status(500).json({ error: 'internal error' });
  }
});
```

## Why it is fixed

`status` is sent as a bound argument with the `$1` placeholder, so the driver transmits the value separately from the statement text and a quote or SQL comment stays data. The `ORDER BY` column cannot be bound, so the request supplies a map key and the query text accepts only `id` or `total`; an unknown key returns 400 before the query runs. The vulnerable version concatenates both values, so `open' OR '1'='1` rewrites the predicate and a crafted sort value rewrites the clause order. Errors are logged with pino and returned as a generic message.

## Test idea

Send `GET /orders?status=open' OR '1'='1` and expect 200 with an empty array and no SQL error text in the response. Send `GET /orders?sort=id; DROP TABLE orders` and expect 400 with `{"error":"invalid sort"}` and that the `orders` table still exists. Send `GET /orders?status=open&sort=total` and expect only open orders sorted by total.
