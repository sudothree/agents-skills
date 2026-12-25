# A01:2025 Broken Access Control: CWE-23 Relative Path Traversal

Reference: [CWE-23](../../../../../references/a01-broken-access-control/classifications/cwe-23.md)

## Vulnerable

```js
// app/reports/actions.js
'use server';

import path from 'node:path';
import { promises as fs } from 'node:fs';

const reportsRoot = '/srv/app/reports';

export async function loadReport(formData) {
  const name = String(formData.get('name') ?? '');

  if (path.isAbsolute(name)) {
    return { error: 'not found' };
  }

  const target = path.join(reportsRoot, name);
  return { body: await fs.readFile(target, 'utf8') };
}
```

The server action rejects an absolute value, but `name=monthly/../../../etc/passwd` still walks up out of the reports root with its `..` segments.

## Fixed

```js
// app/reports/actions.js
'use server';

import path from 'node:path';
import { promises as fs } from 'node:fs';

const reportsRoot = '/srv/app/reports';

export async function loadReport(formData) {
  const name = String(formData.get('name') ?? '');
  const parts = name.split(/[\\/]+/);

  if (
    parts.length === 0 ||
    parts.some((part) => part === '' || part === '.' || part === '..' || part.includes('\0'))
  ) {
    return { error: 'not found' };
  }

  const root = path.resolve(reportsRoot);
  const target = path.resolve(root, ...parts);
  if (!target.startsWith(root + path.sep)) {
    return { error: 'not found' };
  }

  const stats = await fs.lstat(target).catch(() => null);
  if (stats === null || stats.isSymbolicLink() || !stats.isFile()) {
    return { error: 'not found' };
  }

  return { body: await fs.readFile(target, 'utf8') };
}
```

## Why it is fixed

The value is split on `/` and `\`, and any empty segment, `.`, or `..` rejects the action before the path is built, so a relative value cannot contain a parent step. The remaining segments are joined under the fixed reports root, the resolved path is verified to stay inside that root, and `fs.lstat` rejects links and non-files. Every rejection returns the same `{ error: 'not found' }` shape to the form, which gives no information about which report names exist.

## Test idea

Submit the server action with `name` set to `monthly/../../../etc/passwd` and then to `..%5C..%5Cetc%5Cpasswd`. Expect `{ error: 'not found' }` both times and no file content. Submit `name` = `monthly/summary.txt` for a report that exists and expect `{ body: <file text> }`.
