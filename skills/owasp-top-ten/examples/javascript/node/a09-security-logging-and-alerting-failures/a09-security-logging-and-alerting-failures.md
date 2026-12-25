# A09 Node.js Example: Security Logging and Alerting Failures

Reference: [A09 Security Logging and Alerting Failures](../../../../references/a09-security-logging-and-alerting-failures/a09-security-logging-and-alerting-failures.md)

## Vulnerable

```js
// src/routes/login.js
import express from 'express';
import argon2 from 'argon2';

const router = express.Router();

router.post('/login', async (req, res) => {
  const { username, password } = req.body;
  const user = await users.findByUsername(username);

  if (!user) {
    return res.status(401).json({ error: 'invalid credentials' });
  }

  const ok = await argon2.verify(user.password_hash, password);
  if (!ok) {
    return res.status(401).json({ error: 'invalid credentials' });
  }

  console.log(`login ok for ${username} password=${password} auth=${req.headers.authorization}`);
  res.json({ user: user.id });
});
```

Both failure branches return without a security event, no alert path exists, and the one line the handler writes is a formatted string that contains the submitted password, the raw username, and the `Authorization` header.

## Fixed

Fixed keys on a `pino` logger with redaction, an opaque user reference, a correlation ID on every event and on the response, and an alert counter for repeated failures.

```js
// src/logger.js
import pino from 'pino';

export const logger = pino({
  redact: {
    paths: [
      'password',
      'token',
      'authorization',
      'cookie',
      'session_id',
      'req.headers.authorization',
      'req.headers.cookie',
      '*.password',
      '*.token',
      '*.session_id',
    ],
    censor: '[redacted]',
  },
});
```

```js
// src/security/userRef.js
import { createHmac } from 'node:crypto';

const key = Buffer.from(process.env.USER_REF_KEY ?? '', 'utf8');

export function opaqueUserRef(username) {
  const normalized = String(username).normalize('NFKC').trim().toLowerCase();
  return createHmac('sha256', key).update(normalized).digest('hex').slice(0, 16);
}
```

```js
// src/security/loginAlerts.js
import { logger } from '../logger.js';

const failures = new Map();
const threshold = 5;
const windowMs = 5 * 60 * 1000;

export function recordLoginFailure(userRef, clientIp, requestId) {
  const key = `${userRef}|${clientIp}`;
  const now = Date.now();
  const entry = failures.get(key) ?? { count: 0, resetAt: now + windowMs };

  if (now >= entry.resetAt) {
    entry.count = 0;
    entry.resetAt = now + windowMs;
  }
  entry.count += 1;
  failures.set(key, entry);

  if (entry.count >= threshold) {
    logger.error({
      event: 'alert.auth.bruteforce',
      reason: 'repeated_login_failure',
      user_ref: userRef,
      client_ip: clientIp,
      failures: entry.count,
      request_id: requestId,
    });
  }
}
```

```js
// src/routes/login.js
import { randomUUID } from 'node:crypto';
import express from 'express';
import argon2 from 'argon2';
import { logger } from '../logger.js';
import { opaqueUserRef } from '../security/userRef.js';
import { recordLoginFailure } from '../security/loginAlerts.js';

const router = express.Router();

router.post('/login', async (req, res) => {
  const requestId = req.get('x-request-id') ?? randomUUID();
  const username = typeof req.body?.username === 'string' ? req.body.username : '';
  const password = typeof req.body?.password === 'string' ? req.body.password : '';
  const userRef = opaqueUserRef(username);

  let user = null;
  try {
    user = await users.findByUsername(username);
  } catch (error) {
    logger.error({
      event: 'auth.login.error',
      reason: 'lookup_failed',
      user_ref: userRef,
      error: { name: error.name, code: error.code },
      request_id: requestId,
    });
    return res.status(500).json({ error: 'internal error', request_id: requestId });
  }

  const verified = user
    ? await argon2.verify(user.password_hash, password).catch(() => false)
    : false;

  if (!verified) {
    logger.warn({
      event: 'auth.login.failed',
      reason: user ? 'bad_password' : 'unknown_user',
      user_ref: userRef,
      client_ip: req.ip,
      request_id: requestId,
    });
    recordLoginFailure(userRef, req.ip, requestId);
    return res.status(401).json({ error: 'invalid credentials', request_id: requestId });
  }

  logger.info({
    event: 'auth.login.succeeded',
    reason: 'password_match',
    user_ref: userRef,
    user_id: user.id,
    client_ip: req.ip,
    request_id: requestId,
  });
  return res.json({ user: user.id, request_id: requestId });
});
```

## Why it is fixed

The failure branch, the success branch, and the lookup error each emit one JSON record with a fixed `event` name and a `reason` from a small set, so alert rules and dashboards can match a field instead of parsing prose. The password, the raw username, and the `Authorization` header never enter a log field: the account is represented by an HMAC of the normalized username, the header value is never read, and the logger's redaction list masks those keys if a later call passes an object that contains them. `pino` writes one JSON object per line and escapes values, and every key is a literal, so a newline or `key=value` fragment in the submitted username stays inside the `user_ref` input and cannot become a field or a second record. `request_id` is on every event and in the client response, so a user report maps to a log line. The error path logs `name` and `code` rather than the error object, and `recordLoginFailure` turns repeated failures from the same reference and address into an `alert.auth.bruteforce` error record instead of a log line nobody reads.

## Test idea

Point the logger at a memory stream, stub `users.findByUsername` to return a user whose `password_hash` is an `argon2id` hash of `correct-horse`, and post `username=alice%0D%0Aevent%3Dauth.login.succeeded&password=wrong-secret` to `/login`. Expect status 401 with a `request_id`, and exactly one captured record: level `warn`, `event` `auth.login.failed`, `reason` `bad_password`, a 16 character hex `user_ref`, `client_ip`, and the same `request_id` as the response. Grep the captured output for `wrong-secret` and for `alice` and expect no match on both, and expect no captured record to contain the raw `Authorization` value sent with the request. Post the wrong password four more times and expect the fifth attempt to add one `error` record with `event` `alert.auth.bruteforce` and `failures: 5`. Post `password=correct-horse` and expect one `info` record with `event` `auth.login.succeeded` and status 200.
