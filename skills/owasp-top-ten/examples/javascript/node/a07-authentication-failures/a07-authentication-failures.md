# A07 Node.js Example: Authentication Failures

Reference: [A07 Authentication Failures](../../../../references/a07-authentication-failures/a07-authentication-failures.md)

## Vulnerable

```js
// src/routes/login.js
import { Router } from 'express';
import { createHash } from 'node:crypto';
import { pool } from '../db.js';

const router = Router();

router.post('/login', async (req, res) => {
  const { username, password } = req.body;

  const { rows } = await pool.query(
    'SELECT id, password_hash FROM users WHERE username = $1',
    [username],
  );

  if (rows.length === 0) {
    return res.status(401).json({ error: 'user not found' });
  }

  const digest = createHash('sha256').update(password).digest('hex');
  if (rows[0].password_hash !== digest) {
    return res.status(401).json({ error: 'wrong password' });
  }

  const sessionId = rows[0].id.toString();
  return res.redirect('/home?session=' + sessionId);
});

export default router;
```

The handler compares a fast SHA-256 digest with `!==`, answers with distinct errors, has no attempt limit, and puts a predictable session ID in the redirect URL.

## Fixed

```js
// src/routes/login.js
import { Router } from 'express';
import { randomBytes } from 'node:crypto';
import argon2 from 'argon2';
import { pool } from '../db.js';
import { logger } from '../logger.js';
import { loginLimiter } from '../limiters.js';

const router = Router();

const DUMMY_HASH = await argon2.hash(randomBytes(32).toString('hex'), {
  type: argon2.argon2id,
});

function readCookie(header, name) {
  if (!header) return undefined;
  for (const part of header.split(';')) {
    const [key, ...rest] = part.trim().split('=');
    if (key === name) return decodeURIComponent(rest.join('='));
  }
  return undefined;
}

router.post('/login', async (req, res) => {
  const username = typeof req.body.username === 'string' ? req.body.username : '';
  const password = typeof req.body.password === 'string' ? req.body.password : '';
  const source = req.ip;

  if (!loginLimiter.allow(username, source)) {
    return res.status(429).json({ error: 'try again later' });
  }

  const { rows } = await pool.query(
    'SELECT id, password_hash FROM users WHERE username = $1',
    [username],
  );
  const user = rows[0] ?? null;

  let valid = false;
  if (user === null) {
    await argon2.verify(DUMMY_HASH, password).catch(() => false);
  } else {
    valid = await argon2.verify(user.password_hash, password).catch(() => false);
  }

  if (!valid) {
    loginLimiter.recordFailure(username, source);
    logger.warn(
      {
        event: 'auth.login.failed',
        reason: user === null ? 'unknown_user' : 'bad_password',
        user_id: user === null ? null : user.id,
      },
      'login failed',
    );
    return res.status(401).json({ error: 'invalid credentials' });
  }

  loginLimiter.reset(username, source);

  const previousId = readCookie(req.headers.cookie, 'session');
  if (previousId) {
    await pool.query('DELETE FROM sessions WHERE id = $1', [previousId]);
  }

  const sessionId = randomBytes(32).toString('base64url');
  await pool.query(
    "INSERT INTO sessions (id, user_id, expires_at) VALUES ($1, $2, now() + interval '1 hour')",
    [sessionId, user.id],
  );

  res.cookie('session', sessionId, {
    httpOnly: true,
    secure: true,
    sameSite: 'lax',
    path: '/',
    maxAge: 3600 * 1000,
  });
  logger.info({ event: 'auth.login.succeeded', user_id: user.id }, 'login succeeded');
  return res.redirect(303, '/home');
});

export default router;
```

## Why it is fixed

Unknown users and wrong passwords return the same `401` status and body, and the unknown-user path still runs an Argon2id verification against a dummy hash so response timing does not reveal whether the account exists. Passwords are verified with `argon2.verify` against a slow Argon2id hash instead of a plain digest equality check. The limiter keys failures by both account and source address, so credential stuffing is slowed without locking a real user out of the service. Login mints a fresh 256-bit session ID with `randomBytes`, deletes any session ID the browser presented before authentication, and stores the new ID server-side with an expiry. The session cookie is `HttpOnly`, `Secure`, and `SameSite=Lax`, and no session ID appears in the URL. Failures and successes are logged as `auth.login.failed` and `auth.login.succeeded` events with a fixed set of fields.

## Test idea

Send `POST /login` with `{"username":"nobody","password":"secret"}` and with `{"username":"alice","password":"wrong"}`. Expect `401` and body `{"error":"invalid credentials"}` for both, with response times within the same range. Send five failed attempts for `alice` from one client address and expect `401`, then send a sixth and expect `429` with `{"error":"try again later"}`. Send a successful login for `alice` and expect `303` with `Location: /home`, no `session` query parameter, and a `Set-Cookie` header carrying `HttpOnly`, `Secure`, and `SameSite=Lax`. Replay the previous session cookie afterward and expect `401` from `GET /home`.
