# A09 Next.js Example: Security Logging and Alerting Failures

Reference: [A09 Security Logging and Alerting Failures](../../../../references/a09-security-logging-and-alerting-failures/a09-security-logging-and-alerting-failures.md)

## Vulnerable

```js
// app/api/login/route.js
import { NextResponse } from 'next/server';
import argon2 from 'argon2';
import { findUserByUsername } from '@/lib/users';

export async function POST(request) {
  const { username, password } = await request.json();
  const user = await findUserByUsername(username);

  if (!user) {
    return NextResponse.json({ error: 'invalid credentials' }, { status: 401 });
  }

  const ok = await argon2.verify(user.password_hash, password);
  if (!ok) {
    return NextResponse.json({ error: 'invalid credentials' }, { status: 401 });
  }

  console.log(`login ok for ${username} password=${password} cookie=${request.headers.get('cookie')}`);
  return NextResponse.json({ user: user.id });
}
```

```js
// lib/users.js
import pg from 'pg';

const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });

export async function findUserByUsername(username) {
  const { rows } = await pool.query(
    'select id, password_hash from users where username = $1',
    [username],
  );
  return rows[0] ?? null;
}

export const db = pool;
```

Both failure branches return a 401 with no security event, no failure is counted, and the single line that is written puts the submitted password, the raw username, and the session cookie into a formatted string.

## Fixed

A `pino` logger with redaction, an append-only `pg` table for login failures with a window count, and a route handler that emits one event for every outcome.

```js
// lib/logger.js
import pino from 'pino';

export const logger = pino({
  base: { service: 'storefront' },
  redact: {
    paths: [
      'password',
      'token',
      'session_id',
      'authorization',
      'cookie',
      'headers.authorization',
      'headers.cookie',
      '*.password',
      '*.token',
    ],
    censor: '[redacted]',
  },
});
```

```js
// lib/login-audit.js
import { db } from '@/lib/users';

const threshold = 5;

export async function recordLoginFailure({ userId, clientIp, requestId }) {
  await db.query(
    `insert into login_failure_events (user_id, client_ip, request_id, occurred_at)
     values ($1, $2, $3, now())`,
    [userId, clientIp, requestId],
  );

  const { rows } = await db.query(
    `select count(*)::int as failures
       from login_failure_events
      where user_id is not distinct from $1
        and client_ip = $2
        and occurred_at > now() - interval '5 minutes'`,
    [userId, clientIp],
  );
  return rows[0].failures;
}

export function shouldAlert(failures) {
  return failures >= threshold;
}
```

```sql
revoke update, delete on login_failure_events from app_role;
grant insert, select on login_failure_events to app_role;
```

```js
// app/api/login/route.js
import { randomUUID } from 'node:crypto';
import { NextResponse } from 'next/server';
import argon2 from 'argon2';
import { findUserByUsername } from '@/lib/users';
import { logger } from '@/lib/logger';
import { recordLoginFailure, shouldAlert } from '@/lib/login-audit';

export async function POST(request) {
  const requestId = request.headers.get('x-request-id') ?? randomUUID();
  const clientIp = request.headers.get('x-forwarded-for') ?? 'unknown';
  const payload = await request.json().catch(() => null);
  const username = typeof payload?.username === 'string' ? payload.username : '';
  const password = typeof payload?.password === 'string' ? payload.password : '';

  const user = await findUserByUsername(username);
  const userId = user?.id ?? null;
  const verified = user
    ? await argon2.verify(user.password_hash, password).catch(() => false)
    : false;

  if (!verified) {
    logger.warn({
      event: 'auth.login.failed',
      reason: user ? 'bad_password' : 'unknown_user',
      user_id: userId,
      client_ip: clientIp,
      request_id: requestId,
    });
    const failures = await recordLoginFailure({ userId, clientIp, requestId });
    if (shouldAlert(failures)) {
      logger.error({
        event: 'alert.auth.bruteforce',
        reason: 'repeated_login_failure',
        user_id: userId,
        client_ip: clientIp,
        failures,
        request_id: requestId,
      });
    }
    return NextResponse.json({ error: 'invalid credentials', request_id: requestId }, { status: 401 });
  }

  logger.info({
    event: 'auth.login.succeeded',
    reason: 'password_match',
    user_id: user.id,
    client_ip: clientIp,
    request_id: requestId,
  });
  return NextResponse.json({ ok: true, request_id: requestId });
}
```

## Why it is fixed

Every outcome emits one JSON record with a fixed `event` name and a `reason` from a small set, so alert rules match a field instead of prose. The password is never written to a field, the request cookie and `Authorization` header are not logged at all, the handler logs the database `user_id` as an opaque reference instead of the username, and the logger's redaction list masks those keys if a later call passes an object containing them. `pino` writes one record per line with fixed keys, so a newline in the submitted username stays a value inside an event field. `request_id` is on every event and in the response body. `recordLoginFailure` stores each failure in a `pg` table that the application role can only insert into and read, so the audit rows cannot be edited or deleted from the application, and the window count drives an `alert.auth.bruteforce` error record instead of a log line nobody reads.

## Test idea

Run against a test database with the `login_failure_events` table and the grants applied, and capture the logger output. Post `{"username":"alice\nstatus=ok","password":"wrong-secret"}` to `/api/login` with a `session=s3cr3t` cookie and an `Authorization: Bearer tok-live` header. Expect status 401 with a `request_id`, exactly one captured record at level `warn` with `event` `auth.login.failed`, `reason` `unknown_user`, `user_id` null, `client_ip`, and the same `request_id`, and no newline inside the captured record. Grep the captured output for `wrong-secret`, `s3cr3t`, and `tok-live` and expect no match on each, and expect one row in `login_failure_events`. Post a wrong password for a known user five times and expect the fifth response to be 401 with an additional `error` record `alert.auth.bruteforce` and `failures: 5`. As `app_role`, run `update login_failure_events set client_ip = 'x'` and expect a permission denied error. Post the correct password and expect one `info` record `auth.login.succeeded` with `user_id` set.
