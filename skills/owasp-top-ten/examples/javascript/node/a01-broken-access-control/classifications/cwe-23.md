# A01:2025 Broken Access Control: CWE-23 Relative Path Traversal

Reference: [CWE-23](../../../../../references/a01-broken-access-control/classifications/cwe-23.md)

## Vulnerable

```js
// src/routes/templates.js
import path from 'node:path';
import { promises as fs } from 'node:fs';
import express from 'express';
import { templatesRoot } from '../config.js';

export const templatesRouter = express.Router();

templatesRouter.get('/templates', async (req, res) => {
  const name = String(req.query.file ?? '');

  if (path.isAbsolute(name)) {
    res.status(404).json({ error: 'not found' });
    return;
  }

  const target = path.join(templatesRoot, name);
  const body = await fs.readFile(target, 'utf8');
  res.type('text/plain').send(body);
});
```

Absolute paths are rejected, but `file=emails/../../../etc/passwd` still walks up out of the templates root with its `..` segments.

## Fixed

```js
// src/routes/templates.js
import path from 'node:path';
import { promises as fs } from 'node:fs';
import express from 'express';
import { templatesRoot } from '../config.js';

export const templatesRouter = express.Router();

templatesRouter.get('/templates', async (req, res) => {
  const name = String(req.query.file ?? '');
  const parts = name.split(/[\\/]+/);

  if (
    parts.length === 0 ||
    parts.some((part) => part === '' || part === '.' || part === '..' || part.includes('\0'))
  ) {
    res.status(404).json({ error: 'not found' });
    return;
  }

  const root = path.resolve(templatesRoot);
  const target = path.resolve(root, ...parts);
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

  res.type('text/plain').send(await fs.readFile(target, 'utf8'));
});
```

## Why it is fixed

The value is split on both `/` and `\`, and any empty segment, `.`, or `..` rejects the request before the path is built, so parent segments cannot appear even when the name still looks relative. The remaining segments are joined under a fixed root, the resolved path is confirmed to stay under that root, and `fs.lstat` rejects links and non-files. Rejections return the same 404, so probing for a file is not readable from the response.

## Test idea

Request `GET /templates?file=emails/../../../etc/passwd` and `GET /templates?file=..%5C..%5Cetc%5Cpasswd`. Expect 404 and `{"error":"not found"}` for both. Request `GET /templates?file=emails/welcome.txt` and expect 200 with the template text.
