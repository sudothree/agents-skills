# A05:2025 Injection: CWE-77 Improper Neutralization of Special Elements used in a Command ('Command Injection')

Reference: [CWE-77](../../../../../references/a05-injection/classifications/cwe-77.md)

## Vulnerable

```js
// app/admin/backup/actions.js
'use server';

import pino from 'pino';

const logger = pino({ name: 'backup' });

// backupAgent is the vendor SDK for the backup service. `run` sends one command
// line to the service console, which splits the line on `;` and runs each part.
export async function snapshotAction(formData) {
  const volume = String(formData.get('volume') ?? '');

  try {
    await backupAgent.run(`snapshot ${volume}`);
    return { ok: true };
  } catch (error) {
    logger.error({ err: error }, 'snapshot failed');
    return { ok: false, error: 'internal error' };
  }
}
```

The volume value is concatenated into a service console command line, so a `;` in the form field adds a second backup console command even though no OS shell is involved.

## Fixed

```js
// app/admin/backup/actions.js
'use server';

import pino from 'pino';

const logger = pino({ name: 'backup' });
const volumePattern = /^vol-[a-z0-9][a-z0-9-]{0,31}$/;

// backupAgent.exec takes the verb and each operand separately, so the console
// never parses a form value as command syntax.
export async function snapshotAction(formData) {
  const volume = String(formData.get('volume') ?? '');
  if (!volumePattern.test(volume)) {
    return { ok: false, error: 'invalid volume' };
  }

  try {
    await backupAgent.exec(['snapshot', volume]);
    return { ok: true };
  } catch (error) {
    logger.error({ err: error }, 'snapshot failed');
    return { ok: false, error: 'internal error' };
  }
}
```

## Why it is fixed

`backupAgent.exec` receives the fixed verb `snapshot` and the volume as a separate operand, so the console has no single line to split and a `;` inside it stays data. The verb is fixed in the action, so the form cannot choose what the service runs. `volumePattern` accepts only `vol-` followed by lowercase letters, digits, and hyphens, so a value with a separator returns `{ ok: false, error: 'invalid volume' }` before the SDK is called.

## Test idea

Submit the form with `volume=vol-data; delete vol-data` and expect `{ ok: false, error: 'invalid volume' }` while the backup console log holds no new command. Submit `volume=vol-data` and expect `{ ok: true }` and exactly one `snapshot vol-data` entry in the console log.
