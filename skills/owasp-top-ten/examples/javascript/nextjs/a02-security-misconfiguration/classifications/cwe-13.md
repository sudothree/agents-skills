# A02:2025 Security Misconfiguration: CWE-13 ASP.NET Misconfiguration: Password in Configuration File

Reference: [CWE-13](../../../../../references/a02-security-misconfiguration/classifications/cwe-13.md)

## Vulnerable

`next.config.mjs` stores the production reports password in its `env` map. Next.js inlines `env` values at build time, so the value is copied into the build output and the repository.

```js
// next.config.mjs
const nextConfig = {
  env: {
    REPORTS_DB_PASSWORD: 'Pr0d-Passw0rd',
  },
};

export default nextConfig;
```

```js
// lib/pool.js
import pg from 'pg';

export const pool = new pg.Pool({
  host: process.env.DB_HOST,
  user: process.env.DB_USER,
  password: process.env.REPORTS_DB_PASSWORD,
  database: 'reports',
});
```

```js
// app/api/reports/route.js
import { NextResponse } from 'next/server';
import { pool } from '@/lib/pool';

export async function GET() {
  const { rows } = await pool.query('select count(*)::int as count from reports');
  return NextResponse.json({ count: rows[0].count });
}
```

## Fixed

The Next.js config holds no secret. A runtime configuration file stores the path of the password, and the server module reads the secret from the injected file, checks its mode, and rejects empty or default values.

```json
{
  "host": "db",
  "user": "app",
  "database": "reports",
  "passwordFile": "/run/secrets/reports_db_password"
}
```

```js
// next.config.mjs
const nextConfig = {
  output: 'standalone',
};

export default nextConfig;
```

```js
// lib/config.js
import { readFileSync, statSync } from 'node:fs';

const DEFAULT_PASSWORDS = new Set(['', 'changeme', 'postgres', 'password']);

export function loadReportsConfig(path = '/etc/app/reports.json') {
  const config = JSON.parse(readFileSync(path, 'utf8'));
  const { passwordFile, ...database } = config;

  const mode = statSync(passwordFile).mode;
  if ((mode & 0o077) !== 0) {
    throw new Error('reports password file is readable by group or other');
  }

  const password = readFileSync(passwordFile, 'utf8').trim();
  if (DEFAULT_PASSWORDS.has(password)) {
    throw new Error('refusing empty or default reports password');
  }

  return { ...database, password };
}
```

```js
// lib/pool.js
import pg from 'pg';
import { loadReportsConfig } from './config.js';

export const pool = new pg.Pool(loadReportsConfig());
```

## Why it is fixed

The `env` entry is removed from `next.config.mjs`, so `next build` no longer inlines the password into build output. The configuration file holds only `passwordFile`, and the orchestrator mounts the password at `/run/secrets/reports_db_password`, so it never enters the repository or an image layer. The mode check rejects a file readable by group or other, the loader refuses empty or well-known default values, and the config file is read from `/etc/app` rather than the project tree. The route handler is unchanged and still returns the count, now with a credential supplied at runtime.

## Test idea

Run `npm run build` and `grep -r "Pr0d-Passw0rd" .next/ app/ lib/ next.config.mjs`; expect at least one match on the vulnerable tree and no match on the fixed tree. Start the fixed server without the secret mounted, send `GET /api/reports`, and expect 500 with a generic body while the log shows `ENOENT` for `/run/secrets/reports_db_password`. Mount the secret with mode 0644 and expect the log to show `reports password file is readable by group or other`. Mount it with mode 0400 and a strong value and expect `GET /api/reports` to return 200 with `{"count":<n>}`.
