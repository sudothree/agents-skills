# A05:2025 Injection: CWE-88 Improper Neutralization of Argument Delimiters in a Command ('Argument Injection')

Reference: [CWE-88](../../../../../references/a05-injection/classifications/cwe-88.md)

## Vulnerable

```js
// app/api/audit/route.js
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const auditLog = '/var/log/app/audit.log';

export async function GET(request) {
  const { searchParams } = new URL(request.url);
  const pattern = searchParams.get('pattern') ?? '';
  const { stdout } = await execFileAsync('grep', ['-c', pattern, auditLog]);
  return Response.json({ matches: Number(stdout.trim()) });
}
```

`execFile` avoids a shell, but grep still parses its own arguments, so a pattern that starts with `-`, such as `--file=/etc/passwd`, is read as an option and changes what the tool does.

## Fixed

```js
// app/api/audit/route.js
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import pino from 'pino';

const execFileAsync = promisify(execFile);
const logger = pino({ name: 'audit' });
const auditLog = '/var/log/app/audit.log';

export async function GET(request) {
  const { searchParams } = new URL(request.url);
  const pattern = searchParams.get('pattern') ?? '';
  if (pattern.length === 0 || pattern.length > 200 || pattern.startsWith('-')) {
    return Response.json({ error: 'invalid pattern' }, { status: 400 });
  }

  try {
    const { stdout } = await execFileAsync(
      'grep',
      ['-c', '-F', '--', pattern, auditLog],
      { timeout: 5000 },
    );
    return Response.json({ matches: Number(stdout.trim()) });
  } catch (error) {
    logger.error({ err: error }, 'audit search failed');
    return Response.json({ error: 'audit search failed' }, { status: 500 });
  }
}
```

## Why it is fixed

The argument-level controls are added on top of the argv call: a pattern that starts with a dash returns 400, `--` ends option parsing for the pattern, and `-F` treats it as a fixed string instead of a regular expression. The program is fixed and each argument stays in its own argv slot, so the value cannot add another argument, and `timeout` bounds the call. The vulnerable version passes the leading-dash value directly and lets grep interpret it as an option.

## Test idea

Request `/api/audit?pattern=--file=/etc/passwd` and expect the vulnerable handler to return a match count from patterns read out of `/etc/passwd` and the fixed handler to return 400 with `{"error":"invalid pattern"}`. Request `/api/audit?pattern=login%20failed` and expect 200 with the count of lines in `audit.log` that contain the literal text.
