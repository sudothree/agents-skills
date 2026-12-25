# A05:2025 Injection: CWE-94 Improper Control of Generation of Code ('Code Injection')

Reference: [CWE-94](../../../../../references/a05-injection/classifications/cwe-94.md)

## Vulnerable

```js
// app/api/exports/route.js
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, writeFile } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const execFileAsync = promisify(execFile);

export async function POST(request) {
  const { transform } = await request.json();

  const dir = await mkdtemp(join(tmpdir(), 'export-'));
  const script = join(dir, `transform-${randomUUID()}.mjs`);
  await writeFile(script, `const value = ${transform}; process.stdout.write(String(value));`);

  const { stdout } = await execFileAsync(process.execPath, [script], { timeout: 5000 });
  return new Response(stdout, { headers: { 'content-type': 'text/plain' } });
}
```

The request value is written into a script file that the route handler then runs with Node.js, so the value becomes program text instead of data for an export transform.

## Fixed

```js
// app/api/exports/route.js
const transforms = new Map([
  ['upper', (value) => value.toUpperCase()],
  ['trim', (value) => value.trim()],
]);

export async function POST(request) {
  const { name, value } = await request.json();
  const transform = transforms.get(String(name));
  if (!transform || typeof value !== 'string' || value.length > 500) {
    return Response.json({ error: 'invalid export request' }, { status: 400 });
  }

  return new Response(transform(value), {
    headers: { 'content-type': 'text/plain; charset=utf-8' },
  });
}
```

## Why it is fixed

The script generator and the child process are removed, so the route handler no longer writes a file from request text and no longer executes a runtime against it. The request names one of two transforms in a fixed map, and the matching function operates on the value as a string, so an unknown name returns 400 with `{"error":"invalid export request"}` and the value cannot become code. The input is length-bounded before the transform runs.

## Test idea

Send `POST /api/exports` with `{"transform":"process.env.DATABASE_URL"}` and expect the vulnerable handler to return the connection string from the environment. Send `{"name":"process.env.DATABASE_URL","value":"x"}` and expect 400 with `{"error":"invalid export request"}`. Send `{"name":"upper","value":"report"}` and expect 200 with body `REPORT`, and check that the fixed handler creates no files in `tmpdir()`.
