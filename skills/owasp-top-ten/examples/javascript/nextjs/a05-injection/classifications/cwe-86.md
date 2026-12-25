# A05:2025 Injection: CWE-86 Improper Neutralization of Invalid Characters in Identifiers in Web Pages

Reference: [CWE-86](../../../../../references/a05-injection/classifications/cwe-86.md)

## Vulnerable

```js
// app/api/share/route.js
function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (ch) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  })[ch]);
}

export async function GET(request) {
  const { searchParams } = new URL(request.url);
  const label = searchParams.get('label') ?? 'guest';
  return new Response(
    `<section id=${label} data-label="${escapeHtml(label)}"><h2>Shared note</h2></section>`,
    { headers: { 'content-type': 'text/html; charset=utf-8' } },
  );
}
```

The label is written as an unquoted `id` identifier, so a space ends the identifier and the rest of the value becomes new attributes on the `section`.

## Fixed

```jsx
// app/share/page.jsx
const labelPattern = /^[a-z][a-z0-9-]{0,31}$/;

export default async function SharePage({ searchParams }) {
  const params = await searchParams;
  const label = String(params.label ?? 'guest').toLowerCase();
  if (!labelPattern.test(label)) {
    return <p>Invalid label</p>;
  }

  const noteId = `note-${label}`;

  return (
    <section id={noteId} data-label={label}>
      <h2>Shared note</h2>
    </section>
  );
}
```

## Why it is fixed

The identifier is generated on the server from a fixed `note-` prefix plus a label that `labelPattern` limits to lowercase letters, digits, and hyphens, so the value cannot contain spaces, quotes, or angle brackets and the request never controls the identifier alphabet. JSX quotes and escapes both attributes, so even a change to the pattern cannot split the value into further attributes. A label outside the pattern renders `Invalid label` instead of markup.

## Test idea

Request `/share?label=guest%20onmouseover%3Dalert(1)` and expect the vulnerable response to contain `<section id=guest onmouseover=alert(1) ...>` and the fixed page to render `Invalid label` with no `onmouseover` attribute. Request `/share?label=guest` and expect the fixed page to render `id="note-guest"` and `data-label="guest"`.
