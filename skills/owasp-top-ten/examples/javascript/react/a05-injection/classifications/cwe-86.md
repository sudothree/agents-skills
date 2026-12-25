# A05:2025 Injection: CWE-86 Improper Neutralization of Invalid Characters in Identifiers in Web Pages

Reference: [CWE-86](../../../../../references/a05-injection/classifications/cwe-86.md)

## Vulnerable

```jsx
import { useEffect, useRef } from 'react';

export function ShareNote({ label }) {
  const ref = useRef(null);

  useEffect(() => {
    ref.current.innerHTML = `<section id=${label}><h2>Shared note</h2></section>`;
  }, [label]);

  return <div ref={ref} />;
}
```

The label is written as an unquoted `id` identifier through `innerHTML`, so a space ends the identifier and the rest of the value becomes new attributes on the `section`.

## Fixed

```jsx
const idPattern = /^note-[a-z0-9-]+$/;
const labelPattern = /^[a-z][a-z0-9-]{0,31}$/;

export function ShareNote({ noteId, label }) {
  if (!idPattern.test(noteId) || !labelPattern.test(label)) {
    return <p>Invalid note</p>;
  }

  return (
    <section id={noteId} data-label={label}>
      <h2>Shared note</h2>
    </section>
  );
}
```

## Why it is fixed

The identifier is no longer assembled from request text in the browser: `noteId` is issued by the server from a fixed `note-` prefix plus lowercase letters, digits, and hyphens, and the component rejects a value outside `idPattern`. JSX quotes and escapes both attributes, so a space, quote, or angle bracket cannot end the identifier or add attributes, and the label must match a fixed pattern as well. The server still generates the canonical identifier and validates the label; the client check only avoids rendering malformed markup.

## Test idea

Render the vulnerable component with `label="guest onmouseover=alert(1)"` and expect the section to gain an `onmouseover` attribute that runs on hover. Render the fixed component with `noteId="guest onmouseover=alert(1)"` and `label="guest"` and expect `Invalid note` and no `onmouseover` attribute. Render with `noteId="note-share-7"` and `label="guest"` and expect `id="note-share-7"` and `data-label="guest"`.
