# A05:2025 Injection: CWE-78 Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')

Reference: [CWE-78](../../../../../references/a05-injection/classifications/cwe-78.md)

## Vulnerable

```js
// app/api/archive/route.js
import { exec } from 'node:child_process';
import { promisify } from 'node:util';

const execAsync = promisify(exec);

export async function POST(request) {
  const { archive } = await request.json();
  const name = String(archive ?? '');
  const { stdout } = await execAsync(`tar -czf /srv/exports/${name}.tar.gz /srv/data/${name}`);
  return Response.json({ archive: name, bytes: stdout.length });
}
```

The archive name is interpolated into one shell string, so `;`, `$(...)`, or a backtick in the request adds commands to the shell that `exec` starts.

## Fixed

```js
// app/api/archive/route.js
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import pino from 'pino';

const execFileAsync = promisify(execFile);
const logger = pino({ name: 'archive' });
const archiveName = /^[a-z0-9][a-z0-9-]{0,31}$/;

export async function POST(request) {
  const { archive } = await request.json();
  const name = String(archive ?? '');
  if (!archiveName.test(name)) {
    return Response.json({ error: 'invalid archive' }, { status: 400 });
  }

  try {
    await execFileAsync(
      'tar',
      ['-czf', `/srv/exports/${name}.tar.gz`, `/srv/data/${name}`],
      { timeout: 30000 },
    );
    return Response.json({ archive: name, status: 'written' });
  } catch (error) {
    logger.error({ err: error }, 'archive failed');
    return Response.json({ error: 'archive failed' }, { status: 500 });
  }
}
```

## Why it is fixed

`execFile` runs the fixed program `tar` directly with an argv array, so no shell parses the arguments and `;` or `$(...)` in a value has no interpreter. The archive name comes from a pattern that accepts only lowercase letters, digits, and hyphens, so an unknown value returns 400 before the process starts, and the path prefixes keep the operands absolute rather than option-like. `timeout` bounds the child process, and errors are logged with pino and returned as a generic message.

## Test idea

Send `POST /api/archive` with `{"archive":"x; touch /tmp/pwned"}` and expect 400 with `{"error":"invalid archive"}` and `/tmp/pwned` absent. Send `{"archive":"reports-2026"}` and expect 200 and `/srv/exports/reports-2026.tar.gz` written by `tar` with no shell invocation.
