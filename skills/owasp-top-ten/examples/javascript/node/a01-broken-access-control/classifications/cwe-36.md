# A01:2025 Broken Access Control: CWE-36 Absolute Path Traversal

Reference: [CWE-36](../../../../../references/a01-broken-access-control/classifications/cwe-36.md)

## Vulnerable

```js
// src/routes/attachments.js
import path from 'node:path';
import { promises as fs } from 'node:fs';
import express from 'express';
import { attachmentsRoot } from '../config.js';

export const attachmentsRouter = express.Router();

attachmentsRouter.get('/attachments', async (req, res) => {
  const name = String(req.query.file ?? '');
  const target = path.resolve(attachmentsRoot, name);
  res.type('application/octet-stream').send(await fs.readFile(target));
});
```

`path.resolve` discards `attachmentsRoot` for an absolute value, so `file=/etc/passwd` or `file=C:\Windows\win.ini` returns a file from anywhere on the host.

## Fixed

```js
// src/routes/attachments.js
import path from 'node:path';
import { promises as fs } from 'node:fs';
import express from 'express';
import { attachmentsRoot } from '../config.js';

export const attachmentsRouter = express.Router();

attachmentsRouter.get('/attachments', async (req, res) => {
  const name = String(req.query.file ?? '');

  if (
    name === '' ||
    path.isAbsolute(name) ||
    /^[A-Za-z]:/.test(name) ||
    name.startsWith('\\\\') ||
    name.startsWith('//') ||
    name.includes('\0')
  ) {
    res.status(404).json({ error: 'not found' });
    return;
  }

  const root = path.resolve(attachmentsRoot);
  const target = path.resolve(root, name);
  if (!target.startsWith(root + path.sep)) {
    res.status(404).json({ error: 'not found' });
    return;
  }

  let stats;
  try {
    stats = await fs.lstat(target);
  } catch {
    res.status(404).json({ error: 'not found' });
    return;
  }
  if (stats.isSymbolicLink() || !stats.isFile()) {
    res.status(404).json({ error: 'not found' });
    return;
  }

  res.type('application/octet-stream').send(await fs.readFile(target));
});
```

## Why it is fixed

Absolute POSIX paths, drive letter paths, and UNC and device prefixes are rejected before the value is joined to the root, so `path.resolve` can no longer drop the root. After resolution the path is confirmed to sit under the resolved root prefix, and `fs.lstat` rejects a symlink or non-file. The caller gets the same 404 for every rejection.

## Test idea

Request `GET /attachments?file=/etc/passwd`, `GET /attachments?file=C:\Windows\win.ini`, and `GET /attachments?file=%5C%5C%3F%5CC:%5CWindows%5Cwin.ini`. Expect 404 and `{"error":"not found"}` for all three, with no file bytes. Request `GET /attachments?file=report.pdf` and expect 200 with the PDF.
