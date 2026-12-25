# A05:2025 Injection: CWE-90 Improper Neutralization of Special Elements used in an LDAP Query ('LDAP Injection')

Reference: [CWE-90](../../../../../references/a05-injection/classifications/cwe-90.md)

## Vulnerable

```js
import express from 'express';
import pino from 'pino';

const logger = pino({ name: 'directory' });
const router = express.Router();
const userBaseDN = 'ou=users,dc=example,dc=com';

// directory is the application's LDAP client. search sends the filter string as
// given, and the directory server evaluates the parentheses and stars in it.
router.get('/directory', async (req, res) => {
  const uid = String(req.query.uid ?? '');

  try {
    const entries = await directory.search(userBaseDN, {
      scope: 'sub',
      filter: `(uid=${uid})`,
      sizeLimit: 10,
      attributes: ['mail'],
    });
    res.json(entries.map((entry) => entry.mail ?? null));
  } catch (error) {
    logger.error({ err: error }, 'ldap search failed');
    res.status(500).json({ error: 'internal error' });
  }
});
```

The filter is concatenated, so a value such as `*)(uid=*` closes the exact-match clause and adds a wildcard clause that matches other directory entries.

## Fixed

```js
import express from 'express';
import pino from 'pino';

const logger = pino({ name: 'directory' });
const router = express.Router();
const userBaseDN = 'ou=users,dc=example,dc=com';

// escapeFilter encodes the LDAP filter metacharacters as backslash hex pairs so
// the value stays inside the uid equality clause.
function escapeFilter(value) {
  return String(value).replace(/[\\*()\0]/g, (ch) => '\\' + ch.charCodeAt(0).toString(16).padStart(2, '0'));
}

router.get('/directory', async (req, res) => {
  const uid = String(req.query.uid ?? '');
  if (uid.length === 0 || uid.length > 64) {
    return res.status(400).json({ error: 'invalid uid' });
  }

  try {
    const entries = await directory.search(userBaseDN, {
      scope: 'sub',
      filter: `(uid=${escapeFilter(uid)})`,
      sizeLimit: 10,
      attributes: ['mail'],
    });
    res.json(entries.map((entry) => entry.mail ?? null));
  } catch (error) {
    logger.error({ err: error }, 'ldap search failed');
    res.status(500).json({ error: 'internal error' });
  }
});
```

## Why it is fixed

`escapeFilter` turns `*`, `(`, `)`, backslash, and NUL in `uid` into backslash hex pairs, so the value cannot close the `uid=` clause or add a second clause and the lookup matches only the literal uid. The base DN is a constant, so no request value can move the search to another subtree, and `sizeLimit` bounds the result. Empty or oversized input returns 400 before the directory is contacted. The vulnerable version concatenates the raw value, so `*)(uid=*` turns an exact match into a wildcard search.

## Test idea

Send `GET /directory?uid=*)(uid=*)` and expect the fixed handler to return zero entries and the vulnerable handler to return entries for every user. Check the fixed filter log for escaped `\2a`, `\28`, and `\29` in the filter. Send `GET /directory?uid=` and expect 400 with `{"error":"invalid uid"}`. Send `GET /directory?uid=alice` and expect exactly one entry with a `mail` attribute.
