# A01:2025 Broken Access Control: CWE-36 Absolute Path Traversal

Reference: [CWE-36](../../../../../references/a01-broken-access-control/classifications/cwe-36.md)

## Vulnerable

```js
// app/api/attachments/route.js
import path from 'node:path';
import { promises as fs } from 'node:fs';

const attachmentsRoot = '/srv/app/attachments';

export async function GET(request) {
  const name = new URL(request.url).searchParams.get('file') ?? '';
  const target = path.resolve(attachmentsRoot, name);
  const data = await fs.readFile(target);
  return new Response(data);
}
```

`path.resolve` drops `attachmentsRoot` when the value is absolute, so `?file=/etc/passwd` or `?file=C:\Windows\win.ini` returns a file from anywhere on the host.

## Fixed

```js
// app/api/attachments/route.js
import path from 'node:path';
import { promises as fs } from 'node:fs';

const attachmentsRoot = '/srv/app/attachments';

export async function GET(request) {
  const name = new URL(request.url).searchParams.get('file') ?? '';

  if (
    name === '' ||
    path.isAbsolute(name) ||
    /^[A-Za-z]:/.test(name) ||
    name.startsWith('\\\\') ||
    name.startsWith('//') ||
    name.includes('\0')
  ) {
    return Response.json({ error: 'not found' }, { status: 404 });
  }

  const root = path.resolve(attachmentsRoot);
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
  return new Response(data, { headers: { 'content-type': 'application/octet-stream' } });
}
```

## Why it is fixed

Absolute POSIX paths, drive letter paths, and UNC and device prefixes are rejected before the value reaches `path.resolve`, so the root can no longer be discarded. The resolved path is then confirmed to stay under the resolved root prefix, and `fs.lstat` rejects a symlink or anything that is not a regular file. All rejections return the same 404, so a caller learns nothing about the file layout.

## Test idea

Request `GET /api/attachments?file=/etc/passwd`, `GET /api/attachments?file=C:\Windows\win.ini`, and `GET /api/attachments?file=%5C%5C%3F%5CC:%5CWindows%5Cwin.ini`. Expect 404 with `{"error":"not found"}` and no file bytes for each. Request `GET /api/attachments?file=report.pdf` and expect 200 with the PDF bytes.
