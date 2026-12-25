# A01:2025 Broken Access Control: CWE-22 Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')

Reference: [CWE-22](../../../../../references/a01-broken-access-control/classifications/cwe-22.md)

## Vulnerable

```js
// app/api/receipts/route.js
import path from 'node:path';
import { promises as fs } from 'node:fs';

const receiptsRoot = '/srv/app/receipts';

export async function GET(request) {
  const name = new URL(request.url).searchParams.get('file') ?? '';
  const data = await fs.readFile(path.join(receiptsRoot, name));
  return new Response(data, { headers: { 'content-type': 'application/pdf' } });
}
```

A request with `?file=../../etc/passwd` resolves outside the receipts root because the joined path is read without a containment check.

## Fixed

```js
// app/api/receipts/route.js
import path from 'node:path';
import { promises as fs } from 'node:fs';

const receiptsRoot = '/srv/app/receipts';

export async function GET(request) {
  const name = new URL(request.url).searchParams.get('file') ?? '';

  if (name === '' || name === '.' || name === '..' || path.basename(name) !== name) {
    return Response.json({ error: 'not found' }, { status: 404 });
  }

  const root = path.resolve(receiptsRoot);
  const target = path.resolve(root, name);
  if (!target.startsWith(root + path.sep)) {
    return Response.json({ error: 'not found' }, { status: 404 });
  }

  let stats;
  try {
    stats = await fs.lstat(target);
  } catch {
    return Response.json({ error: 'not found' }, { status: 404 });
  }
  if (stats.isSymbolicLink() || !stats.isFile()) {
    return Response.json({ error: 'not found' }, { status: 404 });
  }

  const data = await fs.readFile(target);
  return new Response(data, { headers: { 'content-type': 'application/pdf' } });
}
```

## Why it is fixed

The receipt name must be a single base name, so a separator, `.`, or `..` is rejected before the path is built. The resolved path is checked against the fixed receipts root prefix, and `fs.lstat` rejects a symlink and anything that is not a regular file, so a link inside the directory cannot point the read somewhere else. Every rejection returns the same 404 body, so the caller cannot use the status or body to learn which receipt files exist.

## Test idea

Request `GET /api/receipts?file=../../etc/passwd`, `GET /api/receipts?file=/etc/passwd`, and `GET /api/receipts?file=receipt-2001.pdf`. Expect 404 with `{"error":"not found"}` for the first two and 200 with the PDF bytes for the third. Create a symlink `receipts/link.pdf` that points to `/etc/passwd` and expect 404 for `GET /api/receipts?file=link.pdf` on both trees.
