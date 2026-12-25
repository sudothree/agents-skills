# A01:2025 Broken Access Control: CWE-65 Windows Hard Link

Reference: [CWE-65](../../../../../references/a01-broken-access-control/classifications/cwe-65.md)

## Vulnerable

```js
// src/reports/nightly.js
import path from 'node:path';
import { promises as fs } from 'node:fs';

// The directory ACL grants write to the Users group.
const reportDir = 'C:\\ProgramData\\Orders\\reports';

export async function writeNightlyReport(name, csv) {
  const target = path.join(reportDir, path.basename(name));
  await fs.writeFile(target, csv, 'utf8');
  return target;
}
```

`path.basename` keeps the write inside the report directory, but a user who can write there can create a hard link named `nightly.csv` that points at a protected file, and the write overwrites the linked target.

## Fixed

```js
// src/reports/nightly.js
import { constants, promises as fs } from 'node:fs';
import path from 'node:path';

// The directory ACL allows only Administrators and the service account.
const reportDir = 'C:\\ProgramData\\Orders\\reports';

export async function writeNightlyReport(name, csv) {
  const base = path.basename(name);
  if (base === '' || base === '.' || base === '..') {
    throw new Error('invalid report name');
  }

  const target = path.join(reportDir, base);

  const existing = await fs.lstat(target).catch(() => null);
  if (existing !== null) {
    if (existing.isSymbolicLink() || !existing.isFile()) {
      throw new Error('report path is a link or not a regular file');
    }
    if (existing.nlink !== 1) {
      throw new Error('report path has more than one link');
    }
  }

  const handle = await fs.open(
    target,
    constants.O_WRONLY | constants.O_CREAT | constants.O_TRUNC | constants.O_NOFOLLOW,
    0o600,
  );

  try {
    const stats = await handle.stat();
    if (!stats.isFile() || stats.nlink !== 1) {
      throw new Error('report path is not a single-link regular file');
    }
    await handle.writeFile(csv, 'utf8');
  } finally {
    await handle.close();
  }

  return target;
}
```

## Why it is fixed

Restricting the directory ACL to the service account removes the ability of another user to create a link there, which is the precondition for this attack. The code also refuses to write through anything that resolves as a link and checks the link count: a hard link shares the same file record, so `nlink` above one means the path is not the only name for that data. The check runs on the descriptor after the open and before the write, so a link created in the gap between the `lstat` call and the open is still refused.

## Test idea

Write `nightly.csv` with the fixed writer and expect `fs.statSync(path).nlink === 1`. In a test copy of the directory where the test account may create links, create a hard link named `nightly.csv` to a separate test file with `mklink /H nightly.csv C:\Temp\target.txt`, run the writer, and expect the error `report path has more than one link` and `C:\Temp\target.txt` unchanged. Run `icacls C:\ProgramData\Orders\reports` and expect no allow entry for `Users`.
