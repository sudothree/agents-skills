# A05:2025 Injection: CWE-89 Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')

Reference: [CWE-89](../../../../../references/a05-injection/classifications/cwe-89.md)

## Vulnerable

```jsx
// app/orders/page.jsx
import pg from 'pg';

const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });

export default async function OrdersPage({ searchParams }) {
  const params = await searchParams;
  const status = String(params.status ?? 'open');
  const sort = String(params.sort ?? 'id');

  const { rows } = await pool.query(
    "SELECT id, total FROM orders WHERE status = '" + status + "' ORDER BY " + sort,
  );

  return (
    <ul>
      {rows.map((row) => (
        <li key={row.id}>
          {row.id}: {row.total}
        </li>
      ))}
    </ul>
  );
}
```

Both `status` and the `ORDER BY` fragment are concatenated into the statement, so a quote rewrites the predicate and a sort value adds clauses.

## Fixed

```jsx
// app/orders/page.jsx
import pg from 'pg';
import pino from 'pino';

const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const logger = pino({ name: 'orders' });

const orderSort = new Map([
  ['id', 'id'],
  ['total', 'total'],
]);

export default async function OrdersPage({ searchParams }) {
  const params = await searchParams;
  const status = String(params.status ?? 'open');
  const column = orderSort.get(String(params.sort ?? 'id'));
  if (!column) {
    return <p>Invalid sort</p>;
  }

  try {
    const { rows } = await pool.query(
      `SELECT id, total FROM orders WHERE status = $1 ORDER BY ${column}`,
      [status],
    );

    return (
      <ul>
        {rows.map((row) => (
          <li key={row.id}>
            {row.id}: {row.total}
          </li>
        ))}
      </ul>
    );
  } catch (error) {
    logger.error({ err: error }, 'order lookup failed');
    return <p>Orders unavailable</p>;
  }
}
```

## Why it is fixed

`status` is sent as a bound argument with the `$1` placeholder, so the driver transmits the value separately from the statement and a quote or SQL comment stays data. The `ORDER BY` column cannot be bound, so the request supplies a map key and the query text accepts only `id` or `total`; an unknown key renders `Invalid sort` before the query runs. The vulnerable version concatenates both values, so `open' OR '1'='1` rewrites the predicate and a crafted sort value rewrites the clause order. Errors are logged with pino and rendered as a generic message.

## Test idea

Request `/orders?status=open' OR '1'='1` and expect 200 with an empty list and no SQL error text in the HTML. Request `/orders?sort=id; DROP TABLE orders` and expect `Invalid sort` and that the `orders` table still exists. Request `/orders?status=open&sort=total` and expect only open orders ordered by total.
