# A01 React Example: Broken Access Control

Reference: [A01 Broken Access Control](../../../../references/a01-broken-access-control/a01-broken-access-control.md)

## Vulnerable

```jsx
// src/routes/AfterLogin.jsx
import { useEffect } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';

export function AfterLogin() {
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const next = params.get('next') ?? '/';

  useEffect(() => {
    navigate(next, { replace: true });
  }, [navigate, next]);

  return null;
}
```

```jsx
// src/routes/AdminOrders.jsx
import { Navigate } from 'react-router-dom';

import { useAuth } from '../auth/useAuth.js';

export function AdminOrders() {
  const { user } = useAuth();

  if (user?.role !== 'admin') {
    return <Navigate to="/" replace />;
  }

  return <OrderTable />;
}
```

The redirect navigates to whatever `next` holds, and the admin orders view relies on a client role check that the browser can skip.

## Fixed

```jsx
// src/routes/redirectTarget.js
const allowedTargets = new Map([
  ['orders', '/orders'],
  ['billing', '/billing'],
  ['profile', '/profile'],
]);

export function resolveRedirectTarget(raw, origin) {
  if (allowedTargets.has(raw)) {
    return allowedTargets.get(raw);
  }

  if (typeof raw !== 'string' || !raw.startsWith('/') || raw.startsWith('//')) {
    return '/';
  }

  try {
    const resolved = new URL(raw, origin);
    if (resolved.origin !== origin) {
      return '/';
    }
    return `${resolved.pathname}${resolved.search}${resolved.hash}`;
  } catch {
    return '/';
  }
}
```

```jsx
// src/routes/AfterLogin.jsx
import { useEffect } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';

import { resolveRedirectTarget } from './redirectTarget.js';

export function AfterLogin() {
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const next = resolveRedirectTarget(params.get('next') ?? '', window.location.origin);

  useEffect(() => {
    navigate(next, { replace: true });
  }, [navigate, next]);

  return null;
}
```

```jsx
// src/routes/AdminOrders.jsx
import { Navigate } from 'react-router-dom';

import { useAuth } from '../auth/useAuth.js';

export function AdminOrders() {
  const { hasPermission } = useAuth();

  // Hides the table from accounts without admin:orders:read. This is layout and
  // user experience only. The orders API enforces the permission on the server
  // for every request, so a caller who skips this component gets the same 403.
  if (!hasPermission('admin:orders:read')) {
    return <Navigate to="/" replace />;
  }

  return <OrderTable />;
}
```

## Why it is fixed

The redirect target is resolved by `resolveRedirectTarget` instead of being passed to `navigate` as received: known destinations come from a map on the client, and any other value must be a single-slash path that resolves to the current origin, so `?next=https://evil.example` and `?next=//evil.example` both fall back to `/`. The admin orders component still hides the table for accounts without the permission, and the comment states what it is: a rendering check that keeps the interface honest, not authorization. The server enforces `admin:orders:read` on the orders API, which is the only place the restriction can hold, because a browser can skip this component, call the API directly, or edit the bundle. The same allowlist belongs on any redirect response the server sends, since client code cannot validate a 302 it never runs.

## Test idea

Mount `AfterLogin` in a memory router at `/after-login?next=https://evil.example`, then at `?next=//evil.example`, then at `?next=/orders?tab=2`, and read the location from a test component. Expect `/`, `/`, and `/orders?tab=2`. Call `resolveRedirectTarget('billing', 'https://app.example')` and expect `/billing`. Separately, sign in as a non-admin user and request the orders API with the browser devtools or a direct HTTP client; expect a 403 from the server even though the table never rendered.
