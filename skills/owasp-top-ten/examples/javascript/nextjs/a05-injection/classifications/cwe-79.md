# A05:2025 Injection: CWE-79 Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')

Reference: [CWE-79](../../../../../references/a05-injection/classifications/cwe-79.md)

## Vulnerable

```js
// app/api/preview/route.js
export async function GET(request) {
  const { searchParams } = new URL(request.url);
  const note = searchParams.get('note') ?? '';
  return new Response(`<!doctype html><article>${note}</article>`, {
    headers: { 'content-type': 'text/html; charset=utf-8' },
  });
}
```

The route handler concatenates the query parameter into an HTML response, so a `note` containing `<script>` or an element with an event handler is sent as page markup.

## Fixed

```jsx
// app/preview/page.jsx
export default async function PreviewPage({ searchParams }) {
  const params = await searchParams;
  const note = String(params.note ?? '');

  return (
    <article>
      <p>{note}</p>
    </article>
  );
}
```

## Why it is fixed

The fixed page passes `note` as a JSX text child, so React escapes `&`, `<`, `>`, quotes, and apostrophes and the browser displays the characters instead of creating elements. The route handler string concatenation is gone, and there is no `dangerouslySetInnerHTML` or raw HTML response type. If the note is stored, the server still validates and sanitizes it before saving; the page only encodes the value for the HTML text context.

## Test idea

Request `GET /api/preview?note=%3Cscript%3Ealert(1)%3C/script%3E` and expect the vulnerable response to contain a script element and run the alert. Request `/preview?note=%3Cscript%3Ealert(1)%3C/script%3E` and expect the fixed page HTML to contain `&lt;script&gt;alert(1)&lt;/script&gt;` and no script element in the body. Request `/preview?note=hello` and expect `<p>hello</p>`.
