# A05:2025 Injection: CWE-83 Improper Neutralization of Script in Attributes in a Web Page

Reference: [CWE-83](../../../../../references/a05-injection/classifications/cwe-83.md)

## Vulnerable

```js
// app/api/go/route.js
export async function GET(request) {
  const { searchParams } = new URL(request.url);
  const target = searchParams.get('to') ?? '/';
  return new Response(`<!doctype html><a href="${target}">Continue</a>`, {
    headers: { 'content-type': 'text/html; charset=utf-8' },
  });
}
```

The target is written into an `href` attribute without attribute encoding or a scheme check, so a quote adds an event handler attribute and a `javascript:` URL runs when the link is clicked.

## Fixed

```jsx
// app/go/page.jsx
const allowedSchemes = new Set(['http:', 'https:', 'mailto:']);

function safeHref(value) {
  try {
    const url = new URL(value);
    return allowedSchemes.has(url.protocol) ? url.href : null;
  } catch {
    return null;
  }
}

export default async function GoPage({ searchParams }) {
  const params = await searchParams;
  const href = safeHref(String(params.to ?? ''));

  if (!href) {
    return <p>Blocked link</p>;
  }

  return <a href={href}>Continue</a>;
}
```

## Why it is fixed

`safeHref` parses the value with `new URL` and keeps only `http:`, `https:`, and `mailto:`, so `javascript:` and `data:` URLs return `null` and the page renders `Blocked link` instead of an anchor. JSX quotes the `href` value and escapes its characters, so a quote in the input cannot end the attribute, and the component never builds an `on*` handler attribute from request data. The server still validates any redirect target that it stores or returns, because a client scheme check is not a server control.

## Test idea

Request `/go?to=javascript:alert(1)` and expect the vulnerable response to render `<a href="javascript:alert(1)">Continue</a>` and the fixed page to render `Blocked link` with no anchor. Request `/go?to=%22%20onmouseover%3D%22alert(1)` and expect the fixed page to render `Blocked link` and to contain no `onmouseover` attribute. Request `/go?to=https://example.com/ok` and expect an anchor with `href="https://example.com/ok"`.
