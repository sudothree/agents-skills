# A02 React Example: Security Misconfiguration

Reference: [A02 Security Misconfiguration](../../../../references/a02-security-misconfiguration/a02-security-misconfiguration.md)

## Vulnerable

The production build sets `VITE_BILLING_API_KEY=sk_live_Pr0dKey` and `VITE_DEBUG=true`, so the billing key ships in the browser bundle and the debug panel prints it on every page.

```jsx
// src/config.js
export const config = {
  apiBaseUrl: import.meta.env.VITE_API_BASE_URL ?? '/api',
  billingKey: import.meta.env.VITE_BILLING_API_KEY,
  debug: import.meta.env.VITE_DEBUG === 'true',
};
```

```jsx
// src/App.jsx
import { useState } from 'react';
import { config } from './config.js';

export default function App() {
  const [message, setMessage] = useState('');

  async function pay() {
    const response = await fetch(`${config.apiBaseUrl}/payments`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${config.billingKey}`,
      },
      body: JSON.stringify({ amountCents: 2500 }),
    });
    setMessage(response.ok ? 'paid' : 'failed');
  }

  return (
    <main>
      <button onClick={pay}>Pay</button>
      <p>{message}</p>
      {config.debug && (
        <pre data-testid="debug">
          {JSON.stringify({ billingKey: config.billingKey, apiBaseUrl: config.apiBaseUrl }, null, 2)}
        </pre>
      )}
    </main>
  );
}
```

## Fixed

```jsx
// src/config.js
const apiBaseUrl = import.meta.env.VITE_PUBLIC_API_BASE_URL;
if (!apiBaseUrl) {
  throw new Error('VITE_PUBLIC_API_BASE_URL is required');
}

export const publicConfig = {
  apiBaseUrl,
  debug: import.meta.env.DEV,
};
```

```jsx
// src/App.jsx
import { useState } from 'react';
import { publicConfig } from './config.js';

export default function App() {
  const [message, setMessage] = useState('');

  async function pay() {
    const response = await fetch(`${publicConfig.apiBaseUrl}/payments`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      credentials: 'include',
      body: JSON.stringify({ amountCents: 2500 }),
    });
    setMessage(response.ok ? 'paid' : 'failed');
  }

  return (
    <main>
      <button onClick={pay}>Pay</button>
      <p>{message}</p>
      {publicConfig.debug && (
        <pre data-testid="debug">
          {JSON.stringify({ apiBaseUrl: publicConfig.apiBaseUrl }, null, 2)}
        </pre>
      )}
    </main>
  );
}
```

## Why it is fixed

Vite embeds every `VITE_` value into the client bundle, so the only client configuration is the public API base URL. The billing credential is removed from the bundle and stays on the server, which attaches it to the payment processor request after it checks the session and the amount. The debug panel is gated by `import.meta.env.DEV`, which is false in a production build, so no debug flag from the environment turns it on in production. Browser code cannot keep a secret or enforce authorization, so those controls remain on the server.

## Test idea

On the vulnerable tree, run `npm run build` and `grep -r "sk_live_" dist/`; expect at least one match, load the built page, and expect `pre[data-testid="debug"]` to contain the key. On the fixed tree, set `.env.production` to `VITE_PUBLIC_API_BASE_URL=/api`, run `npm run build`, and expect `grep -r "sk_live_" dist/` to print no match and the built page to render no `pre[data-testid="debug"]`. Click Pay and expect a `POST /api/payments` request with body `{"amountCents":2500}`, no `authorization` header, and a `201` response from the server, whose log shows it attached the billing credential. Click Pay while signed out and expect the server to return `401`.
