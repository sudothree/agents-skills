# A04 React Example: Cryptographic Failures

Reference: [A04 Cryptographic Failures](../../../../references/a04-cryptographic-failures/a04-cryptographic-failures.md)

## Vulnerable

The share form builds a share token from `Math.random`, encrypts the note with an AES-CBC key written into the bundle, and stores the ciphertext under a fixed IV in `localStorage`.

```jsx
// src/ShareNote.jsx
import { useState } from 'react';

const VAULT_KEY = '0123456789abcdef0123456789abcdef';
const IV = '0000000000000000';

function makeShareToken() {
  return Math.random().toString(36).slice(2) + Date.now().toString(36);
}

export function ShareNote() {
  const [note, setNote] = useState('');
  const [sharePath, setSharePath] = useState('');

  async function handleShare(event) {
    event.preventDefault();
    const key = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(VAULT_KEY),
      { name: 'AES-CBC' },
      false,
      ['encrypt'],
    );
    const ciphertext = await crypto.subtle.encrypt(
      { name: 'AES-CBC', iv: new TextEncoder().encode(IV) },
      key,
      new TextEncoder().encode(note),
    );
    localStorage.setItem(
      'draft-note',
      btoa(String.fromCharCode(...new Uint8Array(ciphertext))),
    );
    setSharePath(`/share/${makeShareToken()}`);
  }

  return (
    <form onSubmit={handleShare}>
      <textarea value={note} onChange={(event) => setNote(event.target.value)} />
      <button type="submit">Create share link</button>
      {sharePath && <p>{sharePath}</p>}
    </form>
  );
}
```

`Math.random` output is not unguessable, the key literal is readable in the built bundle, and the zero IV repeats under that key on every share.

## Fixed

The browser keeps only public configuration, generates a random request id from `crypto.getRandomValues`, and sends the note to the server over TLS. The server generates the share token and encrypts stored notes with a key from its secret manager.

```jsx
// src/lib/random.js
export function randomHex(bytes) {
  const value = crypto.getRandomValues(new Uint8Array(bytes));
  return Array.from(value, (byte) => byte.toString(16).padStart(2, '0')).join('');
}
```

```jsx
// src/ShareNote.jsx
import { useState } from 'react';
import { Link } from 'react-router-dom';
import { randomHex } from './lib/random.js';

export function ShareNote() {
  const [note, setNote] = useState('');
  const [sharePath, setSharePath] = useState('');
  const [error, setError] = useState('');

  async function handleShare(event) {
    event.preventDefault();
    const response = await fetch('/api/notes', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Request-Id': randomHex(16),
      },
      credentials: 'same-origin',
      body: JSON.stringify({ note }),
    });
    if (!response.ok) {
      setError('The note could not be shared');
      return;
    }
    const body = await response.json();
    setSharePath(body.sharePath);
  }

  return (
    <form onSubmit={handleShare}>
      <textarea value={note} onChange={(event) => setNote(event.target.value)} />
      <button type="submit">Create share link</button>
      {error && <p role="alert">{error}</p>}
      {sharePath && <Link to={sharePath}>Open share link</Link>}
    </form>
  );
}
```

The server loads its encryption key from a secret manager or HSM, encrypts the note with AES-GCM and a fresh nonce, stores the share token as a hash with an owner, an expiry, and single-use state, and returns only the share path. It checks the session and the note owner on every request. The browser cannot keep a key secret, because any literal in source or configuration is readable in the bundle, so key custody, token issuance, and access control stay on the server.

## Why it is fixed

`crypto.getRandomValues` draws from the browser CSPRNG, so the request id is not predictable, while `Math.random` can be reproduced from generator state. Removing `VAULT_KEY` and `IV` from client code removes a key that every visitor can read and a nonce that repeats under it. The server takes over token generation, AES-GCM encryption with a random nonce, and storage of the key outside the bundle. Client code still cannot enforce server-side controls: the server rejects an unauthenticated request, checks that the caller owns the note, and validates the share token before returning data. A hash computed in the browser is not password hashing either; password verification needs a server-side Argon2id hash with a per-password salt.

## Test idea

On the vulnerable build, run `npm run build` and `grep -r "0123456789abcdef0123456789abcdef" dist/` and expect at least one match, then stub `Math.random` to return `0.5` and `Date.now` to return `1700000000000`, call `makeShareToken()` twice, and expect the same token both times. On the fixed build, run the same grep and expect no output, call `randomHex(16)` twice and expect two different 32-character hex strings, and POST `/api/notes` without a session cookie and expect status 401 with no share path. Submit a note with a valid session and expect a `sharePath` whose token the server generated, then request that share path a second time and expect status 404 or 410 after the single-use state is set.
