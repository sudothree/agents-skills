# A05:2025 Injection: CWE-79 Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')

Reference: [CWE-79](../../../../../references/a05-injection/classifications/cwe-79.md)

## Vulnerable

```jsx
import { useEffect, useState } from 'react';

export function NoteBody({ noteId }) {
  const [note, setNote] = useState(null);

  useEffect(() => {
    fetch(`/api/notes/${encodeURIComponent(noteId)}`)
      .then((response) => response.json())
      .then(setNote);
  }, [noteId]);

  if (!note) {
    return <p>Loading</p>;
  }

  return <article dangerouslySetInnerHTML={{ __html: note.body }} />;
}
```

The note body comes from the server and is inserted with `dangerouslySetInnerHTML`, so stored markup becomes DOM nodes and event handlers run in the page.

## Fixed

```jsx
import { useEffect, useState } from 'react';

export function NoteBody({ noteId }) {
  const [note, setNote] = useState(null);

  useEffect(() => {
    fetch(`/api/notes/${encodeURIComponent(noteId)}`)
      .then((response) => response.json())
      .then(setNote);
  }, [noteId]);

  if (!note) {
    return <p>Loading</p>;
  }

  return (
    <article>
      <p>{note.body}</p>
    </article>
  );
}
```

## Why it is fixed

The body is passed as a JSX text child, so React escapes `&`, `<`, `>`, quotes, and apostrophes and renders the value as a text node, which is the same effect as assigning `textContent`. No `dangerouslySetInnerHTML` sink remains, so `<img src=x onerror=alert(1)>` in the body is displayed instead of creating an element. If the note needs rich HTML, the server must sanitize it with a maintained sanitizer and an explicit allowlist before storage; the server still validates and sanitizes stored note bodies, and client escaping is defense in depth rather than a server control.

## Test idea

Seed a note with body `<img src=x onerror=alert(1)>` and open `NoteBody` for that note. Expect the vulnerable component to create an `img` element in the DOM and run the alert, and the fixed component to render the literal text `&lt;img src=x onerror=alert(1)&gt;` with no `img` element. Seed a note with body `hello` and expect `<p>hello</p>`.
