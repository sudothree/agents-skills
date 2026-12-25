# A01:2025 Broken Access Control: CWE-65 Windows Hard Link

Reference: [CWE-65](../../../../../references/a01-broken-access-control/classifications/cwe-65.md)

## Vulnerable

```js
// app/admin/reports/actions.js
'use server';

import path from 'node:path';
import { promises as fs } from 'node:fs';

// The directory ACL grants write to the Users group.
const reportDir = 'C:\\ProgramData\\App\\reports';

export async function replaceReport(formData) {
  const name = path.basename(String(formData.get('name') ?? ''));
  const csv = String(formData.get('csv') ?? '');
  const target = path.join(reportDir, name);
  await fs.writeFile(target, csv, 'utf8');
  return { ok: true };
}
```

The name is reduced to a base name, but a user who can write the report directory can create a hard link named `nightly.csv` that points at a protected file, and the write overwrites the linked target.

## Fixed

```js
// app/admin/reports/actions.js
'use server';

import { constants, promises as fs } from 'node:fs';
import path from 'node:path';

import { logger } from '@/lib/logger';
import { authorize } from '@/lib/auth';

// The directory ACL allows only Administrators and the service account.
const reportDir = 'C:\\ProgramData\\App\\reports';

export async function replaceReport(formData) {
  const denied = await authorize('reports:write');
  if (denied !== null) {
    return { error: 'forbidden' };
  }

  const base = path.basename(String(formData.get('name') ?? ''));
  if (base === '' || base === '.' || base === '..') {
    return { error: 'invalid report name' };
  }

  const csv = String(formData.get('csv') ?? '');
  const target = path.join(reportDir, base);

  const existing = await fs.lstat(target).catch(() => null);
  if (existing !== null) {
    if (existing.isSymbolicLink() || !existing.isFile()) {
      logger.warn({ event: 'report.write_denied', path: target }, 'report path is a link or not a file');
      return { error: 'report path is a link or not a regular file' };
    }
    if (existing.nlink !== 1) {
      logger.warn({ event: 'report.write_denied', path: target }, 'report path has more than one link');
      return { error: 'report path has more than one link' };
    }
  }

  let handle;
  try {
    handle = await fs.open(
      target,
      constants.O_WRONLY | constants.O_CREAT | constants.O_TRUNC | constants.O_NOFOLLOW,
      0o600,
    );
  } catch {
    return { error: 'report path could not be opened safely' };
  }

  try {
    const stats = await handle.stat();
    if (!stats.isFile() || stats.nlink !== 1) {
      return { error: 'report path is not a single-link regular file' };
    }
    await handle.writeFile(csv, 'utf8');
  } finally {
    await handle.close();
  }

  return { ok: true };
}
```

## Why it is fixed

Restricting the directory ACL to administrators and the service account removes the ability of another user to create a link in that directory, which the attack depends on. The action also refuses a path that resolves as a link and refuses a link count above one, because a hard link shares the same file record and `nlink` above one means another name points at the same data. The check runs on the descriptor after the open and before the write, so a link created between the `lstat` call and the open is still refused, and the action requires the `reports:write` permission first.

## Test idea

Submit the form for `nightly.csv` on the fixed tree and expect `{ ok: true }` with `fs.statSync(path).nlink === 1`. In a test copy of the directory where the test account may create links, run `mklink /H nightly.csv C:\Temp\target.txt`, submit the same form, and expect `{ error: 'report path has more than one link' }` with `C:\Temp\target.txt` unchanged and one warn log with `event: "report.write_denied"`. Run `icacls C:\ProgramData\App\reports` and expect no allow entry for `Users`.
