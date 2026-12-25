# A05:2025 Injection: CWE-80 Improper Neutralization of Script-Related HTML Tags in a Web Page (Basic XSS)

Reference: [CWE-80](../../../../../references/a05-injection/classifications/cwe-80.md)

## Vulnerable

```js
import express from 'express';

const app = express();

app.get('/comments/preview', (req, res) => {
  const comment = String(req.query.comment ?? '');
  const stripped = comment.replace(/<script[^>]*>[\s\S]*?<\/script>/gi, '');
  res.type('html').send(`<div class="comment">${stripped}</div>`);
});
```

The hand-written filter removes `script` elements only and writes the rest of the comment into the HTML body, so any other element that carries script, such as an `img` with an `onerror` attribute, stays in the page.

## Fixed

```js
import express from 'express';

const app = express();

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

app.get('/comments/preview', (req, res) => {
  const comment = String(req.query.comment ?? '');
  res.type('html').send(`<div class="comment">${escapeHtml(comment)}</div>`);
});
```

## Why it is fixed

The fixed handler escapes the whole comment with the HTML entity map, so `<`, `>`, and quotes are decoded as text and the browser cannot create a `script`, `img`, `svg`, or `iframe` element from the value. The tag filter is gone rather than extended, because a hand-written tag and attribute deny list misses script-bearing attributes and unknown elements. The comment field is plain text, so no rich HTML is needed; if rich text were required, a maintained sanitizer with an explicit allowlist would run on the server before storage.

## Test idea

Send `GET /comments/preview?comment=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E` and expect the vulnerable response to contain the raw `img` element and the fixed response to contain `&lt;img src=x onerror=alert(1)&gt;`. Send `GET /comments/preview?comment=%3Cscript%3Ealert(1)%3C/script%3E` and expect the vulnerable response to drop the script and the fixed response to display the literal escaped tag text.
