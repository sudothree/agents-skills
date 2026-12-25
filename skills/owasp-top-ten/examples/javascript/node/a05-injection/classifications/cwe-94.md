# A05:2025 Injection: CWE-94 Improper Control of Generation of Code ('Code Injection')

Reference: [CWE-94](../../../../../references/a05-injection/classifications/cwe-94.md)

## Vulnerable

```js
import express from 'express';
import { mkdtemp, writeFile } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import pino from 'pino';

const logger = pino({ name: 'pricing' });
const router = express.Router();

router.post('/pricing/preview', async (req, res) => {
  const body = String(req.body.body ?? '');

  try {
    const dir = await mkdtemp(join(tmpdir(), 'pricing-'));
    const file = join(dir, `rule-${randomUUID()}.mjs`);
    await writeFile(file, `export function discount(total) { return ${body}; }`);
    const rule = await import(pathToFileURL(file).href);
    res.json({ discount: rule.discount(100) });
  } catch (error) {
    logger.error({ err: error }, 'pricing preview failed');
    res.status(500).json({ error: 'internal error' });
  }
});
```

The request body is written into a module source and imported, so the value becomes the code that the runtime executes rather than data for a pricing function.

## Fixed

```js
import express from 'express';
import pino from 'pino';

const logger = pino({ name: 'pricing' });
const router = express.Router();

const discountRules = new Map([
  ['none', (total) => total],
  ['member', (total) => total * 0.9],
]);

router.post('/pricing/preview', (req, res) => {
  const name = String(req.body.rule ?? 'none');
  const rule = discountRules.get(name);
  if (!rule) {
    return res.status(400).json({ error: 'invalid rule' });
  }
  res.json({ discount: rule(100) });
});
```

## Why it is fixed

The generator is removed: the handler no longer writes a module file from request text and no longer imports it, so the request cannot supply program source. The request names one of two rules in a fixed map, and the matching function computes the discount, so an unknown name returns 400 instead of reaching a fallback. Errors are logged with pino and returned as a generic message.

## Test idea

Send `POST /pricing/preview` with `{"body":"0"}` and expect the vulnerable handler to return `{"discount":0}`. Send the fixed handler `{"rule":"0"}` and expect 400 with `{"error":"invalid rule"}`, and send `{"rule":"member"}` and expect 200 with `{"discount":90}`. Check that the fixed handler writes no files under `tmpdir()`.
