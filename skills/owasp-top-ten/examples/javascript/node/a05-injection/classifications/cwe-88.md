# A05:2025 Injection: CWE-88 Improper Neutralization of Argument Delimiters in a Command ('Argument Injection')

Reference: [CWE-88](../../../../../references/a05-injection/classifications/cwe-88.md)

## Vulnerable

```js
import express from 'express';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import pino from 'pino';

const execFileAsync = promisify(execFile);
const logger = pino({ name: 'commits' });
const router = express.Router();
const repoPath = '/srv/repos/storefront';

router.get('/commits/:ref', async (req, res) => {
  try {
    const { stdout } = await execFileAsync(
      'git',
      ['show', '--stat', '--format=fuller', req.params.ref],
      { cwd: repoPath, timeout: 5000 },
    );
    res.type('text/plain').send(stdout);
  } catch (error) {
    logger.error({ err: error }, 'commit lookup failed');
    res.status(500).json({ error: 'internal error' });
  }
});
```

`execFile` avoids a shell, but git still parses each argv element itself, so a revision such as `--help` or an option that starts with `--` is read as an option instead of a revision.

## Fixed

```js
import express from 'express';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import pino from 'pino';

const execFileAsync = promisify(execFile);
const logger = pino({ name: 'commits' });
const router = express.Router();
const repoPath = '/srv/repos/storefront';
const commitRef = /^[0-9a-f]{7,40}$/;

router.get('/commits/:ref', async (req, res) => {
  const ref = req.params.ref;
  if (!commitRef.test(ref)) {
    return res.status(400).json({ error: 'invalid ref' });
  }

  try {
    const { stdout } = await execFileAsync(
      'git',
      ['show', '--no-patch', '--format=%H', ref],
      { cwd: repoPath, timeout: 5000 },
    );
    res.type('text/plain').send(stdout);
  } catch (error) {
    logger.error({ err: error }, 'commit lookup failed');
    res.status(500).json({ error: 'internal error' });
  }
});
```

## Why it is fixed

The argument-level control is added on top of the argv call: `commitRef` accepts only `7` to `40` lowercase hexadecimal characters, so a value that starts with a dash can never reach git and a leading-dash option returns 400. A tool that accepts a positional operand after options would also get a `--` terminator where it supports one, which ends option parsing for that argument. The program is fixed and each argument stays in its own argv slot, so the value cannot add another argument either.

## Test idea

Send `GET /commits/--help` and expect 400 with `{"error":"invalid ref"}` from the fixed handler while the vulnerable handler returns git usage text. Send `GET /commits/4f2c1a9` and expect 200 with the commit hash `4f2c1a9...` from the fixed handler.
