# A05:2025 Injection: CWE-77 Improper Neutralization of Special Elements used in a Command ('Command Injection')

Reference: [CWE-77](../../../../../references/a05-injection/classifications/cwe-77.md)

## Vulnerable

```js
import express from 'express';
import pino from 'pino';

const logger = pino({ name: 'dns' });
const router = express.Router();

// dnsAdmin is the vendor SDK for the internal DNS appliance. `command` sends one
// command line to the appliance console, which splits the line on `;` and runs
// each part in order.
router.post('/zones/reload', async (req, res) => {
  const zone = String(req.body.zone ?? '');

  try {
    await dnsAdmin.command(`reload zone ${zone}`);
    res.status(202).json({ status: 'reloading' });
  } catch (error) {
    logger.error({ err: error }, 'zone reload failed');
    res.status(500).json({ error: 'internal error' });
  }
});
```

The zone value is concatenated into an appliance console command line, so a `;` in the request adds a second console command even though no OS shell is involved.

## Fixed

```js
import express from 'express';
import pino from 'pino';

const logger = pino({ name: 'dns' });
const router = express.Router();
const zoneName = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/;

// dnsAdmin.exec takes the verb and each operand separately, so the console
// never parses a request value as command syntax.
router.post('/zones/reload', async (req, res) => {
  const zone = String(req.body.zone ?? '');
  if (zone.length > 253 || !zoneName.test(zone)) {
    return res.status(400).json({ error: 'invalid zone' });
  }

  try {
    await dnsAdmin.exec(['reload', 'zone', zone]);
    res.status(202).json({ status: 'reloading' });
  } catch (error) {
    logger.error({ err: error }, 'zone reload failed');
    res.status(500).json({ error: 'internal error' });
  }
});
```

## Why it is fixed

`dnsAdmin.exec` receives the command as a fixed verb plus separate operands, so the appliance console has no single line to split and a `;` inside the zone stays inside the zone operand. The handler fixes `reload` and `zone` itself, so request input cannot choose what the appliance runs. `zoneName` rejects characters outside a dotted hostname shape, so a value the console would read as syntax returns 400 and never reaches the device. Errors are logged with pino and returned as a generic message.

## Test idea

Send `{"zone":"example.com; purge all"}` and expect 400 with `{"error":"invalid zone"}` while the appliance log holds no new command. Send `{"zone":"example.com"}` and expect 202 and exactly one `reload zone example.com` entry in the appliance log.
