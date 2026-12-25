# A05:2025 Injection: CWE-80 Improper Neutralization of Script-Related HTML Tags in a Web Page (Basic XSS)

Reference: [CWE-80](../../../../../references/a05-injection/classifications/cwe-80.md)

## Vulnerable

```jsx
// app/comments/page.jsx
export default async function CommentsPage({ searchParams }) {
  const params = await searchParams;
  const comment = String(params.comment ?? '');
  const stripped = comment.replace(/<script[^>]*>[\s\S]*?<\/script>/gi, '');

  return (
    <ul>
      <li dangerouslySetInnerHTML={{ __html: stripped }} />
    </ul>
  );
}
```

The hand-written filter removes `script` elements only and then writes the remaining text through a raw HTML sink, so an `img` with an `onerror` attribute or an `svg` with an `onload` attribute still runs.

## Fixed

```jsx
// app/comments/page.jsx
export default async function CommentsPage({ searchParams }) {
  const params = await searchParams;
  const comment = String(params.comment ?? '');

  return (
    <ul>
      <li>{comment}</li>
    </ul>
  );
}
```

## Why it is fixed

The fixed page renders the comment as a JSX text child, so React escapes the tags and attributes and the browser cannot create a `script`, `img`, `svg`, or `iframe` element from the value. The tag filter is removed rather than extended, because a hand-written tag deny list misses script-bearing attributes and unknown elements. The comment field is plain text, so no rich HTML is needed; if rich text were required, a maintained sanitizer with an explicit allowlist would run on the server before storage.

## Test idea

Request `/comments?comment=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E` and expect the vulnerable page to render an `img` element and run the alert, and the fixed page to contain `&lt;img src=x onerror=alert(1)&gt;` with no `img` element. Request `/comments?comment=%3Cscript%3Ealert(1)%3C/script%3E` and expect the vulnerable page to drop the script tag while the fixed page displays the literal escaped tag text.
