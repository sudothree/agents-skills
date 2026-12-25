# A05 Node.js Example: Injection

Reference: [A05 Injection](../../../../references/a05-injection/a05-injection.md)

## Vulnerable

The search route concatenates the query into SQL, builds a shell command from the query, evaluates a caller-supplied formula, and returns product names as raw HTML.

```js
import express from 'express';
import { exec } from 'node:child_process';
import pg from 'pg';
import pino from 'pino';

const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const logger = pino({ name: 'products' });
const router = express.Router();

router.get('/products/search', async (req, res) => {
  const q = String(req.query.q ?? '');
  const formula = String(req.query.formula ?? '0');

  const { rows } = await pool.query(
    "SELECT id, name, price, url FROM products WHERE name = '" + q + "'",
  );

  exec('report --filter ' + q, (error) => {
    if (error) {
      logger.error({ err: error }, 'report failed');
    }
  });

  const score = eval(formula);
  const items = rows
    .map((row) => '<li><a href="' + row.url + '">' + row.name + '</a></li>')
    .join('');
  res.type('html').send('<ul>' + items + '</ul><p>Score: ' + score + '</p>');
});

export default router;
```

The request text becomes SQL syntax, shell commands, JavaScript source, and browser markup instead of data.

## Fixed

The query binds the value with a `$1` placeholder, the report tool receives an argv array with no shell, the sort column comes from a fixed map, the score is parsed as a number, and product names are HTML-escaped before output.

```js
import express from 'express';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import pg from 'pg';
import pino from 'pino';

const execFileAsync = promisify(execFile);
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const logger = pino({ name: 'products' });
const router = express.Router();

const productSort = new Map([
  ['name', 'name'],
  ['price', 'price'],
]);

const allowedSchemes = new Set(['http:', 'https:']);

function safeUrl(value) {
  try {
    const url = new URL(value);
    return allowedSchemes.has(url.protocol) ? url.href : null;
  } catch {
    return null;
  }
}

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (ch) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  })[ch]);
}

router.get('/products/search', async (req, res) => {
  const q = String(req.query.q ?? '');
  const sort = productSort.get(String(req.query.sort ?? 'name'));
  if (!sort) {
    return res.status(400).json({ error: 'invalid sort' });
  }

  const score = Number(req.query.formula ?? '0');
  if (!Number.isFinite(score)) {
    return res.status(400).json({ error: 'invalid formula' });
  }

  try {
    const { rows } = await pool.query(
      `SELECT id, name, price, url FROM products WHERE name = $1 ORDER BY ${sort}`,
      [q],
    );

    await execFileAsync('report', ['--filter', q], { timeout: 5000 });

    const items = rows
      .map((row) => {
        const href = safeUrl(row.url);
        const name = escapeHtml(row.name);
        const label = href ? '<a href="' + escapeHtml(href) + '">' + name + '</a>' : name;
        return '<li>' + label + '</li>';
      })
      .join('');
    res.type('html').send('<ul>' + items + '</ul><p>Score: ' + escapeHtml(score) + '</p>');
  } catch (error) {
    logger.error({ err: error }, 'product search failed');
    res.status(500).json({ error: 'internal error' });
  }
});

export default router;
```

## Why it is fixed

`pool.query` sends `q` as a bound parameter with the `$1` placeholder, so quotes and SQL comments in the value stay data, and the `ORDER BY` column comes from `productSort`, so an unknown sort value returns 400 before any SQL runs. `execFile` passes `q` as one argument of a fixed program without a shell and bounds execution with `timeout`, so shell metacharacters have no interpreter. There is no evaluation primitive left: `formula` is parsed as a number and a non-numeric value returns 400. `escapeHtml` encodes product names and the score for the HTML text context, and `safeUrl` keeps only `http` and `https` link targets, so markup or a `javascript:` URL in stored product data is displayed as text rather than parsed. Errors are logged with detail and returned as a generic message.

## Test idea

Send `q = ' OR '1'='1` and expect 200 with an empty list and no product names in the body. Send `q = "; touch /tmp/pwned"` and expect `/tmp/pwned` to be absent while the report stub records one literal argument. Send `q = <script>alert(1)</script>` and expect the response body to contain `&lt;script&gt;alert(1)&lt;/script&gt;`. Send `formula=process.exit(1)` and expect 400 with `{"error":"invalid formula"}`. Send `sort=name; DROP TABLE products` and expect 400 and that the `products` table still exists. Seed a product with URL `javascript:alert(1)` and expect the fixed response to contain the escaped product name with no anchor.
