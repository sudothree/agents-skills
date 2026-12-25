# A02 Node.js Example: Security Misconfiguration

Reference: [A02 Security Misconfiguration](../../../../references/a02-security-misconfiguration/a02-security-misconfiguration.md)

## Vulnerable

The server hardcodes development mode, reflects any origin with credentials, exposes an unauthenticated environment route, sends no security headers, and returns the database error message and stack trace.

```js
// src/server.js
import express from 'express';
import { pool } from './db.js';

const app = express();

app.set('env', 'development');
app.use(express.json());

app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', req.headers.origin ?? '*');
  res.setHeader('Access-Control-Allow-Credentials', 'true');
  next();
});

app.get('/debug/env', (req, res) => {
  res.json(process.env);
});

app.get('/orders', async (req, res) => {
  const { rows } = await pool.query('select id, total from orders');
  res.json(rows);
});

app.use((err, req, res, next) => {
  res.status(500).json({ error: err.message, stack: err.stack });
});

app.listen(3000);
```

## Fixed

```js
// src/config.js
export function loadConfig(env) {
  const allowedOrigins = (env.ALLOWED_ORIGINS ?? '')
    .split(',')
    .map((origin) => origin.trim())
    .filter(Boolean);

  if (allowedOrigins.length === 0) {
    throw new Error('ALLOWED_ORIGINS is required');
  }
  if (!env.DATABASE_URL) {
    throw new Error('DATABASE_URL is required');
  }

  return {
    debug: env.NODE_ENV !== 'production' && env.APP_DEBUG === 'true',
    allowedOrigins,
    port: Number(env.PORT ?? 3000),
  };
}
```

```js
// src/server.js
import { randomUUID } from 'node:crypto';
import express from 'express';
import pino from 'pino';
import { loadConfig } from './config.js';
import { pool } from './db.js';

const config = loadConfig(process.env);
const logger = pino();
const app = express();

app.disable('x-powered-by');
app.use(express.json({ limit: '100kb' }));

app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Content-Security-Policy', "default-src 'self'");
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  next();
});

app.use((req, res, next) => {
  const origin = req.get('Origin');
  if (!origin) {
    return next();
  }
  res.vary('Origin');
  if (!config.allowedOrigins.includes(origin)) {
    return next();
  }
  res.setHeader('Access-Control-Allow-Origin', origin);
  res.setHeader('Access-Control-Allow-Credentials', 'true');
  if (req.method === 'OPTIONS') {
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    res.sendStatus(204);
    return;
  }
  return next();
});

function requireAdmin(req, res, next) {
  if (req.user?.isAdmin !== true) {
    res.status(404).json({ error: 'not found' });
    return;
  }
  next();
}

if (config.debug) {
  app.get('/debug/env', requireAdmin, (req, res) => {
    res.json({ node: process.version, mode: app.get('env') });
  });
}

app.get('/orders', async (req, res) => {
  const { rows } = await pool.query('select id, total from orders');
  res.json(rows);
});

app.use((err, req, res, next) => {
  const requestId = randomUUID();
  logger.error({ err, requestId }, 'unhandled error');
  res.status(500).json({ error: 'internal error', requestId });
});

app.listen(config.port);
```

## Why it is fixed

Debug comes from the environment and defaults to off, so in production the `/debug/env` route is not registered at all, and when debug is on the route returns 404 to a non-admin. The CORS middleware echoes only an origin in the configured allowlist and sends `Vary: Origin`, so an unknown origin receives no grant. The shared header middleware puts the security headers on every response, including error responses. The error handler logs the database error and stack server-side through pino and returns a generic body with a correlation ID. Startup fails when `ALLOWED_ORIGINS` or `DATABASE_URL` is missing, so a copied environment cannot reach production with default configuration.

## Test idea

Start the server with `NODE_ENV=production`, `APP_DEBUG` unset, and the database stopped. Send `GET /orders` with `Origin: https://evil.example` and a valid session cookie. Expect 500 with `{"error":"internal error","requestId":"<uuid>"}`, no database message, no stack, and no file path in the body, plus `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Content-Security-Policy: default-src 'self'`, `Vary: Origin`, and no `Access-Control-Allow-Origin`. Repeat with `Origin: https://app.example.com` and expect `Access-Control-Allow-Origin: https://app.example.com`. Send `GET /debug/env` and expect 404 with no environment values in the body. Start the server with `ALLOWED_ORIGINS` unset and expect a non-zero exit with `ALLOWED_ORIGINS is required` before it binds a port.
