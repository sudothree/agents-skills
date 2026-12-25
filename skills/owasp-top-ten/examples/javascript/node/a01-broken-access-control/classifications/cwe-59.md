# A01:2025 Broken Access Control: CWE-59 Improper Link Resolution Before File Access ('Link Following')

Reference: [CWE-59](../../../../../references/a01-broken-access-control/classifications/cwe-59.md)

## Vulnerable

```js
// src/routes/exports.js
import { promises as fs } from 'node:fs';
import path from 'node:path';
import express from 'express';
import { exportRoot } from '../config.js';

// exportRoot is group writable because the nightly job drops files there.
export const exportsRouter = express.Router();

exportsRouter.get('/exports/:name', async (req, res) => {
  const target = path.join(exportRoot, req.params.name);

  try {
    await fs.access(target);
  } catch {
    res.status(404).json({ error: 'not found' });
    return;
  }

  const body = await fs.readFile(target);
  res.type('text/csv').send(body);
});
```

The permission check runs on the name and the read runs on the same name a moment later, so a file swapped for a symlink between the two calls is followed and its target is returned.

## Fixed

```js
// src/routes/exports.js
import { constants, promises as fs } from 'node:fs';
import path from 'node:path';
import express from 'express';
import { exportRoot } from '../config.js';

export const exportsRouter = express.Router();

exportsRouter.get('/exports/:name', async (req, res) => {
  const name = req.params.name;
  if (name === '' || name === '.' || name === '..' || path.basename(name) !== name) {
    res.status(404).json({ error: 'not found' });
    return;
  }

  const root = path.resolve(exportRoot);
  const target = path.resolve(root, name);
  if (!target.startsWith(root + path.sep)) {
    res.status(404).json({ error: 'not found' });
    return;
  }

  let handle;
  try {
    handle = await fs.open(target, constants.O_RDONLY | constants.O_NOFOLLOW);
  } catch {
    res.status(404).json({ error: 'not found' });
    return;
  }

  try {
    const stats = await handle.stat();
    if (!stats.isFile()) {
      res.status(404).json({ error: 'not found' });
      return;
    }
    const body = await handle.readFile();
    res.type('text/csv').send(body);
  } finally {
    await handle.close();
  }
});
```

## Why it is fixed

There is no separate check step: `fs.open` with `O_NOFOLLOW` refuses a symlink as the file is opened, so a link planted before the request fails with an open error instead of being followed. The metadata check and the read both use the descriptor returned by that open, so a rename or link swap after the open cannot change which file is read. The descriptor check also refuses anything that is not a regular file, and the root prefix check keeps the open inside the export directory. The directory permission should also drop the group write bit, since a directory another account can write is where the competing link comes from.

## Test idea

Put a symlink at `exportRoot/daily.csv` that points to `/etc/shadow` and request `GET /exports/daily.csv`. Expect 404 and `{"error":"not found"}` with no file bytes, and an `ELOOP` error on the server side. Request `GET /exports/report.csv` for a regular file and expect 200 with the CSV. Run a test that swaps `exportRoot/daily.csv` with that symlink while looping the request, and expect every response to be either 404 or the original CSV, never the shadow file.
