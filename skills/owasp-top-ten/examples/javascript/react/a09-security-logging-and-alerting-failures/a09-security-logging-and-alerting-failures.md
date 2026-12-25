# A09 React Example: Security Logging and Alerting Failures

Reference: [A09 Security Logging and Alerting Failures](../../../../references/a09-security-logging-and-alerting-failures/a09-security-logging-and-alerting-failures.md)

## Vulnerable

```jsx
// src/components/CheckoutForm.jsx
import { useState } from 'react';

export function CheckoutForm({ cartId }) {
  const [error, setError] = useState(null);

  async function handleSubmit(event) {
    event.preventDefault();
    const token = localStorage.getItem('access_token');

    try {
      const response = await fetch('/api/checkout', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({ cartId, email: event.target.email.value }),
      });
      const body = await response.json();
      console.log('checkout response', response.status, body, token);
    } catch (err) {
      console.error('checkout failed', err, { token });
      navigator.sendBeacon(
        '/api/telemetry',
        JSON.stringify({ event: 'checkout_failed', err, token }),
      );
      setError(err.message);
    }
  }

  return (
    <form onSubmit={handleSubmit}>
      <input name="email" type="email" />
      <button type="submit">Pay</button>
      {error && <p role="alert">{error}</p>}
    </form>
  );
}
```

The component writes the `access_token` from `localStorage`, the `Authorization` header, the parsed response body, the email address, and the whole caught error object to `console.log`, `console.error`, and a telemetry beacon.

## Fixed

An allowlist helper that copies only fixed keys for a known event name, a fetch that sends the session cookie instead of a token read in JavaScript, and a generic message carrying the server's correlation ID.

```js
// src/lib/telemetry.js
const frames = {
  checkout_failed: ['route', 'status', 'reason'],
  checkout_succeeded: ['route', 'status'],
};

export function reportEvent(name, fields = {}) {
  const allowed = frames[name] ?? [];
  const payload = {
    event: name,
    fields: Object.fromEntries(allowed.map((key) => [key, fields[key] ?? null])),
  };

  if (navigator.sendBeacon) {
    navigator.sendBeacon(
      '/api/telemetry',
      new Blob([JSON.stringify(payload)], { type: 'application/json' }),
    );
    return;
  }
  console.info('client event', payload);
}
```

```jsx
// src/components/CheckoutForm.jsx
import { useState } from 'react';
import { reportEvent } from '../lib/telemetry.js';

export function CheckoutForm({ cartId }) {
  const [error, setError] = useState(null);

  async function handleSubmit(event) {
    event.preventDefault();

    try {
      const response = await fetch('/api/checkout', {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ cartId }),
      });

      const requestId = response.headers.get('x-request-id');

      if (!response.ok) {
        reportEvent('checkout_failed', {
          route: '/api/checkout',
          status: response.status,
          reason: 'server_rejected',
        });
        setError('Could not complete checkout. Reference: ' + (requestId ?? 'unknown'));
        return;
      }

      reportEvent('checkout_succeeded', { route: '/api/checkout', status: response.status });
      setError(null);
    } catch {
      reportEvent('checkout_failed', {
        route: '/api/checkout',
        status: 0,
        reason: 'network_error',
      });
      setError('Could not complete checkout. Check your connection and try again.');
    }
  }

  return (
    <form onSubmit={handleSubmit}>
      <input name="email" type="email" />
      <button type="submit">Pay</button>
      {error && <p role="alert">{error}</p>}
    </form>
  );
}
```

## Why it is fixed

The component no longer reads the `access_token` from `localStorage`, and the token, the `Authorization` header, the response body, the email address, and the error object never reach a console call or a beacon. The checkout body is now `{ cartId }` alone, so the server takes the buyer from the session instead of from browser state. `reportEvent` looks up the event name in `frames` and copies only those keys, so a secret added to `fields` is dropped before the payload is built. The session now travels in a cookie the server sets, and the UI shows a generic message plus the `x-request-id` the server returned, which is where an investigation starts. This is a client-side data hygiene control only: console output and beacons from a page are still readable by browser extensions, support tools, and session-replay scripts, so the server must emit the security events, redact its own log fields, and be the place that records and alerts on them.

## Test idea

Render `CheckoutForm` with `cartId="c-1"`, set `localStorage.access_token` to `tok-secret-123`, fill the email input with `buyer@example.test`, and stub `fetch` to return status 500 with header `x-request-id: abc123`. Expect `console.log` to be called zero times, the beacon body to parse to `{"event":"checkout_failed","fields":{"route":"/api/checkout","status":500,"reason":"server_rejected"}}`, the string `tok-secret-123` to appear in no console call argument and in no beacon body, the alert text to be `Could not complete checkout. Reference: abc123`, and the beacon body to contain no `email`, `Authorization`, or `err` key. Then stub `fetch` to reject and expect the beacon body `reason` to be `network_error` with `status: 0` and the generic connection message.
