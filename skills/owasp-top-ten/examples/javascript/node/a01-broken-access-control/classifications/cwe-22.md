# A01:2025 Broken Access Control: CWE-22 Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')

Reference: [CWE-22](../../../../../references/a01-broken-access-control/classifications/cwe-22.md)

## Vulnerable

```js
// src/routes/invoices.js
import path from 'node:path';
import express from 'express';
import { invoicesRoot } from '../config.js';

export const invoicesRouter = express.Router();

invoicesRouter.get('/invoices', (req, res) => {
  const name = String(req.query.file ?? '');
  res.sendFile(path.join(invoicesRoot, name));
});
```

A request with `file=../../etc/passwd` resolves outside the invoices root because the joined path is sent without a containment check.

## Fixed

```js
// src/routes/invoices.js
import path from 'node:path';
import { promises as fs } from 'node:fs';
import express from 'express';
import { invoicesRoot } from '../config.js';

export const invoicesRouter = express.Router();

invoicesRouter.get('/invoices', async (req, res) => {
  const name = String(req.query.file ?? '');

  if (name === '' || name === '.' || name === '..' || path.basename(name) !== name) {
    res.status(404).json({ error: 'not found' });
    return;
  }

  const root = path.resolve(invoicesRoot);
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

  res.type('application/pdf');
  res.sendFile(target);
});
```

## Why it is fixed

The request value must be a single base name, so any separator, `.`, or `..` is rejected before the path is built. The joined path is resolved and checked to stay under the fixed invoices root, then `fs.lstat` rejects a symlink and any entry that is not a regular file, so a link inside the directory cannot redirect the read. Every rejection returns the same 404 with `{"error":"not found"}`, so the caller cannot probe which invoices exist.

## Test idea

Request `GET /invoices?file=../../etc/passwd`, `GET /invoices?file=/etc/passwd`, and `GET /invoices?file=invoice-1001.pdf`. Expect 404 and `{"error":"not found"}` for the first two, and 200 with the PDF body for the third. Create a symlink `invoices/leak.pdf` that points to `/etc/passwd` and expect 404 for `GET /invoices?file=leak.pdf`.
