# A01:2025 Broken Access Control: CWE-61 UNIX Symbolic Link (Symlink) Following

Reference: [CWE-61](../../../../../references/a01-broken-access-control/classifications/cwe-61.md)

## Vulnerable

```js
// app/profile/actions.js
'use server';

import path from 'node:path';
import { promises as fs } from 'node:fs';

import { getSessionUserId } from '@/lib/session';

// /tmp/profile-avatars keeps mode 0o1777, so any account on the host can write there.
const uploadDir = '/tmp/profile-avatars';

export async function uploadAvatar(formData) {
  const userId = await getSessionUserId();
  const file = formData.get('avatar');
  const bytes = Buffer.from(await file.arrayBuffer());

  const target = path.join(uploadDir, `${userId}-${path.basename(file.name)}`);
  await fs.writeFile(target, bytes);
  return { ok: true };
}
```

The server runs as the service account that can write root-owned paths, and `fs.writeFile` follows a symlink another account placed at the predictable name, so an upload lands on the link target.

## Fixed

```js
// app/profile/actions.js
'use server';

import { constants, promises as fs } from 'node:fs';
import path from 'node:path';

import { getSessionUserId } from '@/lib/session';

const uploadRoot = '/var/lib/app/avatars';

export async function uploadAvatar(formData) {
  const userId = await getSessionUserId();
  if (userId === null) {
    return { error: 'unauthorized' };
  }

  const file = formData.get('avatar');
  const bytes = Buffer.from(await file.arrayBuffer());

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
    return { error: 'upload directory is not private' };
  }

  const target = path.join(dir, path.basename(file.name));
  let handle;
  try {
    handle = await fs.open(
      target,
      constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW,
      0o600,
    );
  } catch (err) {
    if (err.code === 'EEXIST' || err.code === 'ELOOP') {
      return { error: 'upload target exists or is a link' };
    }
    throw err;
  }

  try {
    const stats = await handle.stat();
    if (!stats.isFile()) {
      return { error: 'upload target is not a regular file' };
    }
    await handle.writeFile(bytes);
  } finally {
    await handle.close();
  }

  return { ok: true };
}
```

## Why it is fixed

Each user's avatar directory is created under the service account with mode `0o700`, and the action verifies it is a real directory with no group or other permission bits, so another account cannot create the link at all. The open adds `O_NOFOLLOW` and `O_EXCL`, so a link or an existing path fails instead of being written through, and the bytes go to the descriptor whose `fstat` result is checked to be a regular file. The uploaded data therefore cannot overwrite a file chosen by the other account.

## Test idea

On the vulnerable tree, create `/tmp/profile-avatars/7-avatar.png` from a lower privileged account as a symlink to `/etc/cron.d/backup`, then upload user 7's `avatar.png` through the form and expect the bytes to appear in `/etc/cron.d/backup`. On the fixed tree, place the same link inside `/var/lib/app/avatars/7`, submit the form, and expect `{ error: 'upload target exists or is a link' }` with `/etc/cron.d/backup` unchanged. On a clean directory, expect `{ ok: true }` and `ls -ld /var/lib/app/avatars/7` to show `drwx------`.
