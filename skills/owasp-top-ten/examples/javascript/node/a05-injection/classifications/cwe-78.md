# A05:2025 Injection: CWE-78 Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')

Reference: [CWE-78](../../../../../references/a05-injection/classifications/cwe-78.md)

## Vulnerable

```js
import express from 'express';
import { exec } from 'node:child_process';
import pino from 'pino';

const logger = pino({ name: 'uploads' });
const router = express.Router();
const uploadId = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

router.post('/uploads/:id/thumbnail', (req, res) => {
  const id = req.params.id;
  if (!uploadId.test(id)) {
    return res.status(400).json({ error: 'invalid upload id' });
  }

  const size = String(req.query.size ?? '256');
  exec(`convert uploads/${id}.png -resize ${size}x${size} thumbs/${id}.png`, (error) => {
    if (error) {
      logger.error({ err: error }, 'thumbnail failed');
      return res.status(500).json({ error: 'internal error' });
    }
    res.status(201).json({ id });
  });
});
```

The `size` value is interpolated into one shell string, so `;` or `$(...)` in the query adds commands to the shell that `exec` starts.

## Fixed

```js
import express from 'express';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import pino from 'pino';

const execFileAsync = promisify(execFile);
const logger = pino({ name: 'uploads' });
const router = express.Router();
const uploadId = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const sizes = new Set(['128', '256', '512']);

router.post('/uploads/:id/thumbnail', async (req, res) => {
  const id = req.params.id;
  if (!uploadId.test(id)) {
    return res.status(400).json({ error: 'invalid upload id' });
  }

  const size = String(req.query.size ?? '256');
  if (!sizes.has(size)) {
    return res.status(400).json({ error: 'invalid size' });
  }

  try {
    await execFileAsync(
      'convert',
      [`uploads/${id}.png`, '-resize', `${size}x${size}`, `thumbs/${id}.png`],
      { timeout: 10000 },
    );
    res.status(201).json({ id });
  } catch (error) {
    logger.error({ err: error }, 'thumbnail failed');
    res.status(500).json({ error: 'internal error' });
  }
});
```

## Why it is fixed

`execFile` runs the fixed program `convert` directly with an argv array, so no shell parses the arguments and a `;` or `$(...)` in a value has no interpreter. The size comes from the `sizes` set, so the only accepted values are `128`, `256`, and `512`, and an unknown value returns 400 before the process starts. `timeout` bounds the child process. The upload id is already restricted to a UUID shape, so the file paths come from a checked value, and errors are logged with pino and returned as a generic message.

## Test idea

Send `POST /uploads/3f2a9c1e-1b2c-4d5e-8f90-123456789abc/thumbnail?size=256; touch /tmp/pwned` and expect 400 with `{"error":"invalid size"}` and `/tmp/pwned` absent. Send the same request with `size=256` and expect 201 and `thumbs/3f2a9c1e-1b2c-4d5e-8f90-123456789abc.png` to exist.
