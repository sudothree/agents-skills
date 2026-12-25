# A02 Next.js Example: Security Misconfiguration

Reference: [A02 Security Misconfiguration](../../../../references/a02-security-misconfiguration/a02-security-misconfiguration.md)

## Vulnerable

The app sends a wildcard CORS header with credentials, omits security headers, serves an unauthenticated environment route, and returns the database error message and stack trace from a route handler.

```js
// next.config.mjs
const nextConfig = {
  async headers() {
    return [
      {
        source: '/:path*',
        headers: [
          { key: 'Access-Control-Allow-Origin', value: '*' },
          { key: 'Access-Control-Allow-Credentials', value: 'true' },
        ],
      },
    ];
  },
};

export default nextConfig;
```

```js
// app/api/debug/env/route.js
import { NextResponse } from 'next/server';

export async function GET() {
  return NextResponse.json(process.env);
}
```

```js
// app/api/orders/route.js
import { NextResponse } from 'next/server';
import { pool } from '@/lib/pool';

export async function GET() {
  try {
    const { rows } = await pool.query('select id, total from orders');
    return NextResponse.json(rows);
  } catch (error) {
    return NextResponse.json(
      { error: error.message, stack: error.stack },
      { status: 500 },
    );
  }
}
```

## Fixed

```js
// next.config.mjs
const nextConfig = {
  poweredByHeader: false,
  async headers() {
    return [
      {
        source: '/:path*',
        headers: [
          { key: 'X-Content-Type-Options', value: 'nosniff' },
          { key: 'X-Frame-Options', value: 'DENY' },
          { key: 'Content-Security-Policy', value: "default-src 'self'" },
          { key: 'Strict-Transport-Security', value: 'max-age=31536000; includeSubDomains' },
        ],
      },
    ];
  },
};

export default nextConfig;
```

```js
// instrumentation.js
export function register() {
  if (!process.env.ALLOWED_ORIGINS) {
    throw new Error('ALLOWED_ORIGINS is required');
  }
  if (!process.env.DATABASE_URL) {
    throw new Error('DATABASE_URL is required');
  }
}
```

```js
// middleware.js
import { NextResponse } from 'next/server';

const allowedOrigins = new Set(
  (process.env.ALLOWED_ORIGINS ?? '')
    .split(',')
    .map((origin) => origin.trim())
    .filter(Boolean),
);

export function middleware(request) {
  const origin = request.headers.get('origin');
  if (!origin) {
    return NextResponse.next();
  }

  if (request.method === 'OPTIONS') {
    const response = new NextResponse(null, { status: 204 });
    response.headers.append('Vary', 'Origin');
    if (!allowedOrigins.has(origin)) {
      return response;
    }
    response.headers.set('Access-Control-Allow-Origin', origin);
    response.headers.set('Access-Control-Allow-Credentials', 'true');
    response.headers.set('Access-Control-Allow-Methods', 'GET, POST');
    response.headers.set('Access-Control-Allow-Headers', 'Content-Type');
    return response;
  }

  const response = NextResponse.next();
  response.headers.append('Vary', 'Origin');
  if (!allowedOrigins.has(origin)) {
    return response;
  }
  response.headers.set('Access-Control-Allow-Origin', origin);
  response.headers.set('Access-Control-Allow-Credentials', 'true');
  return response;
}

export const config = {
  matcher: '/api/:path*',
};
```

```js
// app/api/debug/env/route.js
import { NextResponse } from 'next/server';
import { isAdmin } from '@/lib/auth';

export async function GET(request) {
  const debugEnabled =
    process.env.NODE_ENV !== 'production' && process.env.APP_DEBUG === 'true';

  if (!debugEnabled || !(await isAdmin(request))) {
    return NextResponse.json({ error: 'not found' }, { status: 404 });
  }

  return NextResponse.json({ node: process.version, mode: process.env.NODE_ENV });
}
```

```js
// app/api/orders/route.js
import { randomUUID } from 'node:crypto';
import { NextResponse } from 'next/server';
import { logger } from '@/lib/logger';
import { pool } from '@/lib/pool';

export async function GET() {
  const requestId = randomUUID();
  try {
    const { rows } = await pool.query('select id, total from orders');
    return NextResponse.json(rows);
  } catch (error) {
    logger.error({ err: error, requestId }, 'orders query failed');
    return NextResponse.json({ error: 'internal error', requestId }, { status: 500 });
  }
}
```

## Why it is fixed

The security headers come from `next.config.mjs` and apply to every route, and `poweredByHeader: false` stops the framework from advertising itself. CORS is handled in middleware with an exact allowlist from `ALLOWED_ORIGINS`, `Vary: Origin`, and no wildcard, so an unknown origin receives no grant and an allowed origin is echoed as configured. The debug route returns 404 unless the runtime is non-production, `APP_DEBUG` is explicitly true, and the caller is an admin. The orders route logs the database error server-side and returns a generic body with a correlation ID. `instrumentation.js` fails server startup when the required environment config is missing.

## Test idea

Run `npm run build` and `npm start` with `NODE_ENV=production`, `APP_DEBUG` unset, `ALLOWED_ORIGINS=https://app.example.com`, and the database stopped. Send `GET /api/orders` with `Origin: https://evil.example` and a valid session cookie. Expect 500 with `{"error":"internal error","requestId":"<uuid>"}`, no database message, and no stack, plus `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Content-Security-Policy: default-src 'self'`, `Strict-Transport-Security`, `Vary: Origin`, and no `Access-Control-Allow-Origin`. Repeat with `Origin: https://app.example.com` and expect `Access-Control-Allow-Origin: https://app.example.com`. Send `GET /api/debug/env` and expect 404 with `{"error":"not found"}`. Start the server with `ALLOWED_ORIGINS` unset and expect startup to fail with `ALLOWED_ORIGINS is required`.
