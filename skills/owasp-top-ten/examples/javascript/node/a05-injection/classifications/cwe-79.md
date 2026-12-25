# A05:2025 Injection: CWE-79 Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')

Reference: [CWE-79](../../../../../references/a05-injection/classifications/cwe-79.md)

## Vulnerable

```js
import express from 'express';

const app = express();

app.get('/hello', (req, res) => {
  const name = String(req.query.name ?? '');
  res.type('html').send(`<!doctype html><h1>Hello ${name}</h1>`);
});
```

The greeting response is assembled with template interpolation, so a `name` value containing `<script>` or an element with an event handler is written into the HTML page as markup.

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

// html is an auto-escaping template tag for HTML text: every interpolated value
// is encoded instead of being concatenated as markup.
function html(strings, ...values) {
  let out = strings[0];
  for (let index = 0; index < values.length; index += 1) {
    out += String(values[index]).replace(/[&<>"']/g, (ch) => entities.get(ch));
    out += strings[index + 1];
  }
  return out;
}

app.get('/hello', (req, res) => {
  const name = String(req.query.name ?? '');
  res.type('html').send(html`<!doctype html><h1>Hello ${name}</h1>`);
});
```

## Why it is fixed

The `html` tag keeps the template source static and encodes every interpolated value with the HTML entity map before it reaches the response, so `<`, `>`, quotes, and ampersands in `name` render as text instead of markup. The value is passed as data to the encoder rather than cast to a raw HTML type, which matches the rule against wrapping request input in a raw HTML helper. The response sets an HTML content type, so the browser parses the encoded body as HTML text and no script element or event handler is created.

## Test idea

Send `GET /hello?name=%3Cscript%3Ealert(1)%3C/script%3E` and expect the vulnerable response to contain `<script>alert(1)</script>` and the fixed response to contain `&lt;script&gt;alert(1)&lt;/script&gt;`. Send `GET /hello?name=ada` and expect `<h1>Hello ada</h1>` from the fixed handler.
