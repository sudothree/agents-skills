# A05:2025 Injection: CWE-86 Improper Neutralization of Invalid Characters in Identifiers in Web Pages

Reference: [CWE-86](../../../../../references/a05-injection/classifications/cwe-86.md)

## Vulnerable

```js
import express from 'express';

const app = express();

app.get('/share', (req, res) => {
  const label = String(req.query.label ?? 'guest');
  const escaped = label.replace(/"/g, '&quot;');
  res.type('html').send(
    `<section id=${label} data-label="${escaped}"><h2>Shared note</h2></section>`,
  );
});
```

The label is placed in an unquoted `id` identifier, so a space ends the identifier and the remaining text becomes new attributes on the `section`.

## Fixed

```js
import express from 'express';
import { randomUUID } from 'node:crypto';

const app = express();
const labelPattern = /^[a-z][a-z0-9-]{0,31}$/;

const entities = new Map([
  ['&', '&amp;'],
  ['<', '&lt;'],
  ['>', '&gt;'],
  ['"', '&quot;'],
  ["'", '&#39;'],
]);

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (ch) => entities.get(ch));
}

app.get('/share', (req, res) => {
  const label = String(req.query.label ?? 'guest').toLowerCase();
  if (!labelPattern.test(label)) {
    return res.status(400).json({ error: 'invalid label' });
  }

  const noteId = `note-${randomUUID()}`;
  res.type('html').send(
    `<section id="${noteId}" data-label="${escapeHtml(label)}"><h2>Shared note</h2></section>`,
  );
});
```

## Why it is fixed

The element identifier is generated on the server as `note-` plus a UUID, so its alphabet is fixed to lowercase hexadecimal digits and hyphens and the request never supplies identifier characters. The attribute is quoted, so even a change to the pattern cannot split the value into further attributes. The request label is checked against `labelPattern` and rejected with 400 when it contains spaces, quotes, or other identifier-breaking characters, and the label that remains for display is HTML-escaped in `data-label`.

## Test idea

Send `GET /share?label=guest%20onmouseover%3Dalert(1)` and expect 400 with `{"error":"invalid label"}` from the fixed handler and no `onmouseover=` attribute in the response, while the vulnerable handler returns `<section id=guest onmouseover=alert(1) ...>`. Send `GET /share?label=guest` and expect 200 with a quoted `id` matching `^note-[0-9a-f-]{36}$` and `data-label="guest"`.
