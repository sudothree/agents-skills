# A07 Next.js Example: Authentication Failures

Reference: [A07 Authentication Failures](../../../../references/a07-authentication-failures/a07-authentication-failures.md)

## Vulnerable

```js
// app/api/login/route.js
import { createHash } from 'node:crypto';
import { cookies } from 'next/headers';
import { pool } from '@/lib/db';

export async function POST(request) {
  const { username, password } = await request.json();

  const { rows } = await pool.query(
    'SELECT id, password_hash FROM users WHERE username = $1',
    [username],
  );

  if (rows.length === 0) {
    return Response.json({ error: 'user not found' }, { status: 401 });
  }

  const digest = createHash('sha256').update(password).digest('hex');
  if (rows[0].password_hash !== digest) {
    return Response.json({ error: 'wrong password' }, { status: 401 });
  }

  const cookieStore = await cookies();
  cookieStore.set('session', String(rows[0].id));
  return Response.json({ location: `/home?session=${rows[0].id}` });
}
```

The route handler compares a fast SHA-256 digest with `!==`, returns distinct errors, has no attempt limit, sets a session cookie that is the user ID, and points the browser at a URL carrying that same ID.

## Fixed

```js
// app/api/login/route.js
import { randomBytes } from 'node:crypto';
import { cookies } from 'next/headers';
import argon2 from 'argon2';
import { pool } from '@/lib/db';
import { logger } from '@/lib/logger';
import {
  allowAttempt,
  recordFailure,
  clearFailures,
} from '@/lib/login-limiter';

const DUMMY_HASH = await argon2.hash(randomBytes(32).toString('hex'), {
  type: argon2.argon2id,
});

export async function POST(request) {
  const body = await request.json().catch(() => ({}));
  const username = typeof body.username === 'string' ? body.username : '';
  const password = typeof body.password === 'string' ? body.password : '';
  const source =
    request.headers.get('x-forwarded-for')?.split(',')[0]?.trim() ?? 'unknown';

  if (!(await allowAttempt(username, source))) {
    return Response.json(
      { error: 'try again later' },
      { status: 429, headers: { 'Retry-After': '900' } },
    );
  }

  const { rows } = await pool.query(
    'SELECT id, password_hash FROM users WHERE username = $1',
    [username],
  );
  const user = rows[0] ?? null;

  let valid = false;
  try {
    valid = await argon2.verify(user === null ? DUMMY_HASH : user.password_hash, password);
  } catch {
    valid = false;
  }

  if (!valid) {
    await recordFailure(username, source);
    logger.warn(
      {
        event: 'auth.login.failed',
        reason: user === null ? 'unknown_user' : 'bad_password',
        user_id: user === null ? null : user.id,
      },
      'login failed',
    );
    return Response.json({ error: 'invalid credentials' }, { status: 401 });
  }

  await clearFailures(username, source);

  const cookieStore = await cookies();
  const previous = cookieStore.get('session')?.value;
  if (previous) {
    await pool.query('DELETE FROM sessions WHERE id = $1', [previous]);
  }

  const sessionId = randomBytes(32).toString('base64url');
  await pool.query(
    "INSERT INTO sessions (id, user_id, expires_at) VALUES ($1, $2, now() + interval '1 hour')",
    [sessionId, user.id],
  );

  cookieStore.set('session', sessionId, {
    httpOnly: true,
    secure: true,
    sameSite: 'lax',
    path: '/',
    maxAge: 3600,
  });
  logger.info({ event: 'auth.login.succeeded', user_id: user.id }, 'login succeeded');
  return Response.json({ location: '/home' });
}
```

## Why it is fixed

Unknown users and wrong passwords return the same `401` status and `{"error":"invalid credentials"}` body, and the unknown-user path runs an Argon2id verification against a dummy hash so timing does not disclose whether the account exists. Passwords are verified with `argon2.verify` against a slow hash. The limiter records failures per account and per source address, which slows credential stuffing without locking a real user out, and the next request inside the window returns `429` with `Retry-After`. A successful login mints a fresh 256-bit session ID with `randomBytes`, deletes the session row for any ID the browser presented, stores the new row with an expiry, and sets the cookie through the Next.js `cookies()` API with `httpOnly`, `secure`, `sameSite: 'lax'`, and `path: '/'`. The response returns `location: "/home"`, so no session ID appears in a URL or response body. Security events are logged with pino using fixed event names and fields.

## Test idea

Send `POST /api/login` with `{"username":"nobody","password":"secret"}` and with `{"username":"alice","password":"wrong"}`. Expect `401` and `{"error":"invalid credentials"}` for both, with similar response times. Send five failed attempts for `alice` from one source address and expect `401`, then send a sixth and expect `429` with `{"error":"try again later"}` and a `Retry-After: 900` header. Send valid credentials and expect `200` with `{"location":"/home"}`, a `Set-Cookie` header carrying `HttpOnly`, `Secure`, and `SameSite=Lax`, and no `session` parameter in the body. Replay the previous session cookie against `GET /api/me` and expect `401`.
