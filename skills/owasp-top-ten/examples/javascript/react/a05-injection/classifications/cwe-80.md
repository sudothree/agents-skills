# A05:2025 Injection: CWE-80 Improper Neutralization of Script-Related HTML Tags in a Web Page (Basic XSS)

Reference: [CWE-80](../../../../../references/a05-injection/classifications/cwe-80.md)

## Vulnerable

```jsx
import { useEffect, useRef } from 'react';

export function CommentItem({ comment }) {
  const ref = useRef(null);

  useEffect(() => {
    const stripped = comment.replace(/<script[^>]*>[\s\S]*?<\/script>/gi, '');
    ref.current.innerHTML = stripped;
  }, [comment]);

  return <div ref={ref} />;
}
```

The hand-written filter removes `script` elements only and assigns the rest through `innerHTML`, so an `img` with an `onerror` attribute or an `svg` with an `onload` attribute stays in the DOM and runs.

## Fixed

```jsx
import { useEffect, useRef } from 'react';

export function CommentItem({ comment }) {
  const ref = useRef(null);

  useEffect(() => {
    ref.current.textContent = comment;
  }, [comment]);

  return <p ref={ref} />;
}
```

## Why it is fixed

`textContent` writes the comment as a text node, so `<`, `>`, and attribute characters are displayed and the browser cannot create a `script`, `img`, `svg`, or `iframe` element from the value. The tag filter is removed rather than extended, because a hand-written tag deny list misses script-bearing attributes and unknown elements. The comment field is plain text, so no rich HTML is needed; if rich text were required, a maintained sanitizer with an explicit allowlist would run on the server before storage. The server still validates and length-checks the comment before it is saved, because client output encoding is not a server control.

## Test idea

Render `CommentItem` with `comment="<img src=x onerror=alert(1)>"`. Expect the vulnerable component to create an `img` element and run the alert, and the fixed component to render the literal text `<img src=x onerror=alert(1)>` as a text node with no `img` element. Render with `comment="<script>alert(1)</script>"` and expect the vulnerable component to drop the script while the fixed component displays the literal escaped text.
