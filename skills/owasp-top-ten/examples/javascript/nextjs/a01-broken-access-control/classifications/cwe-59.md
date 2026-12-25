# A01:2025 Broken Access Control: CWE-59 Improper Link Resolution Before File Access ('Link Following')

Reference: [CWE-59](../../../../../references/a01-broken-access-control/classifications/cwe-59.md)

## Vulnerable

```js
// app/api/exports/[name]/route.js
import path from 'node:path';
import { promises as fs } from 'node:fs';

// /srv/app/exports is writable by the overnight import job as well as the app.
const exportRoot = '/srv/app/exports';

export async function GET(request, { params }) {
  const { name } = await params;
  const target = path.join(exportRoot, name);

  try {
    await fs.access(target);
  } catch {
    return Response.json({ error: 'not found' }, { status: 404 });
  }

  const data = await fs.readFile(target);
  return new Response(data, { headers: { 'content-type': 'text/csv' } });
}
```

The check and the read both use the name, so a file replaced with a symlink between the two calls is followed and its target is returned.

## Fixed

```js
// app/api/exports/[name]/route.js
import { constants, promises as fs } from 'node:fs';
import path from 'node:path';

const exportRoot = '/srv/app/exports';

export async function GET(request, { params }) {
  const { name } = await params;

  if (name === '' || name === '.' || name === '..' || path.basename(name) !== name) {
    return Response.json({ error: 'not found' }, { status: 404 });
  }

  const root = path.resolve(exportRoot);
  const target = path.resolve(root, name);
  if (!target.startsWith(root + path.sep)) {
    return Response.json({ error: 'not found' }, { status: 404 });
  }

  let handle;
  try {
    handle = await fs.open(target, constants.O_RDONLY | constants.O_NOFOLLOW);
  } catch {
    return Response.json({ error: 'not found' }, { status: 404 });
  }

  try {
    const stats = await handle.stat();
    if (!stats.isFile()) {
      return Response.json({ error: 'not found' }, { status: 404 });
    }
    const data = await handle.readFile();
    return new Response(data, { headers: { 'content-type': 'text/csv' } });
  } finally {
    await handle.close();
  }
}
```

## Why it is fixed

The handler no longer checks a name and then opens it. `fs.open` with `O_NOFOLLOW` refuses a symlink at open time, so a link placed before the request fails the open instead of being followed. The metadata check and the read use the descriptor from that open, so replacing the path afterwards cannot change which file is read, and a non-regular file is refused. The export directory should also lose group write so the other service account cannot place the competing link in the first place.

## Test idea

Create a symlink at `/srv/app/exports/daily.csv` that points to `/etc/shadow`, then request `GET /api/exports/daily.csv`. Expect 404 with `{"error":"not found"}`, no shadow bytes, and an `ELOOP` error in the server log. Request `GET /api/exports/report.csv` for a regular file and expect 200 with the CSV. Run a loop that swaps `daily.csv` for that symlink while repeating the request and expect every response to be either 404 or the original CSV.
