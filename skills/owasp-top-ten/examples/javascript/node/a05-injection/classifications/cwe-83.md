# A05:2025 Injection: CWE-83 Improper Neutralization of Script in Attributes in a Web Page

Reference: [CWE-83](../../../../../references/a05-injection/classifications/cwe-83.md)

## Vulnerable

```js
import express from 'express';

const app = express();

app.get('/go', (req, res) => {
  const target = String(req.query.url ?? '/');
  res.type('html').send(`<!doctype html><a href="${target}">Continue</a>`);
});
```

The URL value is written into an `href` attribute with no attribute encoding and no scheme check, so a quote adds an event handler attribute and a `javascript:` URL runs when the link is clicked.

## Fixed

```js
import express from 'express';

const app = express();
const allowedSchemes = new Set(['http:', 'https:', 'mailto:']);

const entities = new Map([
  ['&', '&amp;'],
  ['<', '&lt;'],
  ['>', '&gt;'],
  ['"', '&quot;'],
  ["'", '&#39;'],
]);

function escapeAttribute(value) {
  return String(value).replace(/[&<>"']/g, (ch) => entities.get(ch));
}

function safeUrl(value) {
  try {
    const url = new URL(value, 'https://app.example.com');
    return allowedSchemes.has(url.protocol) ? url.href : null;
  } catch {
    return null;
  }
}

app.get('/go', (req, res) => {
  const href = safeUrl(String(req.query.url ?? ''));
  if (!href) {
    return res.status(400).json({ error: 'invalid url' });
  }
  res.type('html').send(`<!doctype html><a href="${escapeAttribute(href)}">Continue</a>`);
});
```

## Why it is fixed

`safeUrl` parses the value with `new URL` and keeps only `http:`, `https:`, and `mailto:`, so a `javascript:` or `data:` URL returns 400 before any markup is built. `escapeAttribute` encodes the resolved URL for the attribute context, so quotes and angle brackets cannot end the attribute or add an `on*` handler, and the handler never builds an event handler attribute from request data in the first place. The anchor is the only attribute that receives the value, and the parser normalizes the URL before encoding it.

## Test idea

Send `GET /go?url=javascript:alert(1)` and expect 400 with `{"error":"invalid url"}` from the fixed handler, while the vulnerable handler returns an anchor whose `href` is `javascript:alert(1)`. Send `GET /go?url=%22%20onmouseover%3D%22alert(1)` and expect the fixed response to contain no `onmouseover=` attribute and the encoded value in the quoted `href`. Send `GET /go?url=https://example.com/ok` and expect 200 with `<a href="https://example.com/ok">Continue</a>`.
