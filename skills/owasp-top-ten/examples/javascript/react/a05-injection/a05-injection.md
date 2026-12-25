# A05 React Example: Injection

Reference: [A05 Injection](../../../../references/a05-injection/a05-injection.md)

## Vulnerable

The note view renders the server-returned body with `dangerouslySetInnerHTML` and sends the share URL to `window.location.assign` without a scheme check, so stored markup and a `javascript:` URL run in the page.

```jsx
import { useEffect, useState } from 'react';

export function NoteView({ noteId }) {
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
      <h1>{note.title}</h1>
      <div dangerouslySetInnerHTML={{ __html: note.body }} />
      <button type="button" onClick={() => window.location.assign(note.shareUrl)}>
        Open share link
      </button>
    </article>
  );
}
```

The raw HTML sink turns stored note text into markup, and the URL sink accepts any protocol the browser will run.

## Fixed

The note body renders as JSX text, and the share URL passes a scheme allowlist before it reaches `window.location.assign`.

```jsx
import { useEffect, useState } from 'react';

const allowedSchemes = new Set(['http:', 'https:']);

function safeUrl(value) {
  try {
    const url = new URL(value, window.location.origin);
    return allowedSchemes.has(url.protocol) ? url.href : null;
  } catch {
    return null;
  }
}

export function NoteView({ noteId }) {
  const [note, setNote] = useState(null);

  useEffect(() => {
    let active = true;
    fetch(`/api/notes/${encodeURIComponent(noteId)}`)
      .then((response) => response.json())
      .then((data) => {
        if (active) {
          setNote(data);
        }
      });
    return () => {
      active = false;
    };
  }, [noteId]);

  if (!note) {
    return <p>Loading</p>;
  }

  const shareUrl = safeUrl(note.shareUrl);

  return (
    <article>
      <h1>{note.title}</h1>
      <p>{note.body}</p>
      {shareUrl ? (
        <button type="button" onClick={() => window.location.assign(shareUrl)}>
          Open share link
        </button>
      ) : (
        <p>Share link unavailable</p>
      )}
    </article>
  );
}
```

## Why it is fixed

JSX text children escape the value and render it as a text node, which is the same effect as assigning `textContent`, and no `dangerouslySetInnerHTML` sink remains, so `<img src=x onerror=alert(1)>` in the body is displayed instead of creating an element. `safeUrl` resolves the value with `new URL` and accepts only `http:` and `https:`, so `javascript:alert(1)` returns `null` and the component renders `Share link unavailable` instead of navigating. The fixed code uses no evaluation primitive. The client checks are defense in depth: the server still validates and sanitizes stored note bodies before saving them, and it validates share URLs before returning them.

## Test idea

Seed a note with body `<img src=x onerror=alert(1)>` and share URL `javascript:alert(1)`. Render `NoteView` on the vulnerable build and expect an `img` element in the DOM and an alert when the body loads. Render the fixed component and expect the body text to appear as literal `&lt;img src=x onerror=alert(1)&gt;`, no `img` element, and `Share link unavailable` with no button that calls `window.location.assign`.
