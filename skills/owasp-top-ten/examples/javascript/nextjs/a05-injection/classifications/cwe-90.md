# A05:2025 Injection: CWE-90 Improper Neutralization of Special Elements used in an LDAP Query ('LDAP Injection')

Reference: [CWE-90](../../../../../references/a05-injection/classifications/cwe-90.md)

## Vulnerable

```js
// app/directory/actions.js
'use server';

import pino from 'pino';

const logger = pino({ name: 'directory' });
const baseDN = 'ou=users,dc=example,dc=com';

// directory is the application's LDAP client. search sends the filter string as
// given, and the directory server evaluates the parentheses and stars in it.
export async function findUserAction(formData) {
  const uid = String(formData.get('uid') ?? '');

  try {
    const entries = await directory.search(baseDN, {
      scope: 'sub',
      filter: `(uid=${uid})`,
      sizeLimit: 10,
      attributes: ['mail'],
    });
    return { entries: entries.map((entry) => entry.mail ?? null) };
  } catch (error) {
    logger.error({ err: error }, 'ldap search failed');
    return { error: 'internal error' };
  }
}
```

The filter is concatenated from the form field, so `*)(uid=*)` closes the exact-match clause and adds a wildcard clause that returns other directory entries.

## Fixed

```js
// app/directory/actions.js
'use server';

import pino from 'pino';

const logger = pino({ name: 'directory' });
const baseDN = 'ou=users,dc=example,dc=com';
const uidPattern = /^[a-z0-9._-]{1,64}$/;

function escapeFilter(value) {
  return String(value).replace(/[\\*()\0]/g, (ch) => '\\' + ch.charCodeAt(0).toString(16).padStart(2, '0'));
}

export async function findUserAction(formData) {
  const uid = String(formData.get('uid') ?? '');
  if (!uidPattern.test(uid)) {
    return { error: 'invalid uid' };
  }

  try {
    const entries = await directory.search(baseDN, {
      scope: 'sub',
      filter: `(uid=${escapeFilter(uid)})`,
      sizeLimit: 10,
      attributes: ['mail'],
    });
    return { entries: entries.map((entry) => entry.mail ?? null) };
  } catch (error) {
    logger.error({ err: error }, 'ldap search failed');
    return { error: 'internal error' };
  }
}
```

## Why it is fixed

The filter is built inside a fixed base DN with `escapeFilter`, which encodes `*`, `(`, `)`, backslash, and NUL as backslash hex pairs, so even a value that contains filter syntax cannot close the `uid=` clause or add a clause. `uidPattern` rejects filter metacharacters with `{ error: 'invalid uid' }`, and the escape remains as defense in depth if the pattern widens later. `sizeLimit` bounds the result, and errors are logged with pino and returned as a generic message.

## Test idea

Submit the form with `uid=*)(uid=*)` and expect `{ error: 'invalid uid' }` with no LDAP search call, while the vulnerable action returns entries for every user. Submit `uid=alice` and expect exactly one entry with a `mail` attribute. Unit-check `escapeFilter('a*(b)')` and expect `a\2a\28b\29`.
