# A01:2025 Broken Access Control: CWE-61 UNIX Symbolic Link (Symlink) Following

Reference: [CWE-61](../../../../../references/a01-broken-access-control/classifications/cwe-61.md)

## Vulnerable

```js
// src/uploads/avatar.js
import path from 'node:path';
import { promises as fs } from 'node:fs';

// /var/run/shared-uploads is mode 0o1777, so every local account can write there.
const uploadDir = '/var/run/shared-uploads';

export async function storeAvatar(userId, filename, bytes) {
  const target = path.join(uploadDir, `${userId}-${path.basename(filename)}`);
  await fs.writeFile(target, bytes);
  return target;
}
```

The worker runs as the service account with write access to root-owned files, and `fs.writeFile` follows a symlink that another account placed at the predictable target name, so the upload lands on the link target.

## Fixed

```js
// src/uploads/avatar.js
import { constants, promises as fs } from 'node:fs';
import path from 'node:path';

const uploadRoot = '/var/lib/orders/uploads';

export async function storeAvatar(userId, filename, bytes) {
  const dir = path.join(uploadRoot, String(userId));
  await fs.mkdir(dir, { mode: 0o700 }).catch((err) => {
    if (err.code !== 'EEXIST') {
      throw err;
    }
  });

  const dirStats = await fs.lstat(dir);
  if (
    !dirStats.isDirectory() ||
    dirStats.isSymbolicLink() ||
    (dirStats.mode & 0o077) !== 0
  ) {
    throw new Error('upload directory is not private');
  }

  const target = path.join(dir, path.basename(filename));
  let handle;
  try {
    handle = await fs.open(
      target,
      constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW,
      0o600,
    );
  } catch (err) {
    if (err.code === 'EEXIST' || err.code === 'ELOOP') {
      throw new Error('upload target exists or is a link');
    }
    throw err;
  }

  try {
    const stats = await handle.stat();
    if (!stats.isFile()) {
      throw new Error('upload target is not a regular file');
    }
    await handle.writeFile(bytes);
  } finally {
    await handle.close();
  }

  return target;
}
```

## Why it is fixed

Each user gets a directory under the service account that no other account can write, checked to be a real directory with no group or other permission bits, so another account cannot place a link at the target name at all. The open uses `O_NOFOLLOW` and `O_EXCL`, so a link or an existing path fails instead of being written through, and the write goes to the descriptor whose `fstat` result is confirmed to be a regular file. The bytes therefore cannot reach a file the attacking account chose.

## Test idea

On the vulnerable tree, create `/var/run/shared-uploads/7-avatar.png` as a symlink to `/etc/cron.d/backup` from a lower privileged account, then store user 7's `avatar.png` and expect the bytes to appear in `/etc/cron.d/backup`. On the fixed tree, place the same link inside `/var/lib/orders/uploads/7` from an account that can write it, run the store, and expect the error `upload target exists or is a link` with `/etc/cron.d/backup` unchanged. On a clean user directory, expect the file to be created with mode `0600` inside `/var/lib/orders/uploads/<id>` and `ls -ld /var/lib/orders/uploads/7` to show `drwx------`.
