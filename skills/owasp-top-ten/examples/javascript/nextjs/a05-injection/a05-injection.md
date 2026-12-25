# A05 Next.js Example: Injection

Reference: [A05 Injection](../../../../references/a05-injection/a05-injection.md)

## Vulnerable

The Server Component concatenates the search parameter into SQL, runs a shell string built from it, evaluates the score formula, injects the product name as raw HTML, and passes the product URL straight to a link.

```jsx
// app/search/page.jsx
import { exec } from 'node:child_process';
import pg from 'pg';

const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });

export default async function SearchPage({ searchParams }) {
  const { q = '', formula = '0' } = await searchParams;

  const { rows } = await pool.query(
    "SELECT id, name, url FROM products WHERE name = '" + q + "'",
  );

  exec('report --filter ' + q);

  const score = eval(formula);

  return (
    <main>
      <p>Score: {score}</p>
      <ul>
        {rows.map((row) => (
          <li key={row.id}>
            <a href={row.url} dangerouslySetInnerHTML={{ __html: row.name }} />
          </li>
        ))}
      </ul>
    </main>
  );
}
```

The request text becomes SQL syntax, a shell command, JavaScript source, and browser markup instead of data.

## Fixed

The query binds the value with a `$1` placeholder, `execFile` receives an argv array without a shell, the score is parsed as a number, product names render as JSX text, and link targets pass a scheme allowlist before they reach an anchor.

```jsx
// app/search/page.jsx
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import pg from 'pg';
import pino from 'pino';

const execFileAsync = promisify(execFile);
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const logger = pino({ name: 'search' });

const allowedSchemes = new Set(['http:', 'https:']);

function safeHref(value) {
  try {
    const url = new URL(value);
    return allowedSchemes.has(url.protocol) ? url.href : null;
  } catch {
    return null;
  }
}

export default async function SearchPage({ searchParams }) {
  const { q = '', formula = '0' } = await searchParams;
  const score = Number(formula);
  if (!Number.isFinite(score)) {
    return <p>Invalid score</p>;
  }

  try {
    const { rows } = await pool.query(
      'SELECT id, name, url FROM products WHERE name = $1',
      [q],
    );

    await execFileAsync('report', ['--filter', q], { timeout: 5000 });

    return (
      <main>
        <p>Score: {score}</p>
        <ul>
          {rows.map((row) => {
            const href = safeHref(row.url);
            return (
              <li key={row.id}>
                {href ? <a href={href}>{row.name}</a> : <span>{row.name}</span>}
              </li>
            );
          })}
        </ul>
      </main>
    );
  } catch (error) {
    logger.error({ err: error }, 'search failed');
    return <p>Search unavailable</p>;
  }
}
```

## Why it is fixed

`pool.query` sends `q` as a bound parameter with the `$1` placeholder, so quotes and SQL comments stay data. `execFile` passes `q` as one argument of a fixed program without a shell and bounds the call with `timeout`, so shell metacharacters have no interpreter. The score formula is parsed as a number instead of evaluated, and a non-numeric value renders `Invalid score`. JSX text children are escaped by React, so `row.name` is displayed as text rather than parsed as HTML, and `safeHref` returns only an `http` or `https` URL, so a `javascript:` or `data:` target renders as plain text instead of a link. Errors are logged with pino and rendered as a generic message.

## Test idea

Request `/search?q=' OR '1'='1` and expect an empty list and no product names in the HTML. Request `/search?q="; touch /tmp/pwned"` and expect the report stub to record one literal argument and `/tmp/pwned` to be absent. Request `/search?formula=process.exit(1)` and expect `Invalid score` with no process exit. Seed a product named `<script>alert(1)</script>` with URL `javascript:alert(1)` and request `/search?q=widget`; expect the response to contain `&lt;script&gt;`, no script element, and a `span` with the product name rather than an anchor.
