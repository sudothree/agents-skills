# A07 React Example: Authentication Failures

Reference: [A07 Authentication Failures](../../../../references/a07-authentication-failures/a07-authentication-failures.md)

## Vulnerable

```jsx
// src/pages/Login.jsx
import { useState } from 'react';
import { useNavigate } from 'react-router-dom';

const DEMO_USER = 'admin';
const DEMO_PASSWORD = 'demo1234';

export default function Login() {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const navigate = useNavigate();

  async function handleSubmit(event) {
    event.preventDefault();

    if (username === DEMO_USER && password === DEMO_PASSWORD) {
      localStorage.setItem('token', 'demo-admin-token');
      navigate('/dashboard');
      return;
    }

    const response = await fetch('/api/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ username, password }),
    });
    if (!response.ok) {
      setError('Login failed');
      return;
    }
    const body = await response.json();
    localStorage.setItem('token', body.token);
    navigate('/dashboard');
  }

  return (
    <form onSubmit={handleSubmit}>
      <input value={username} onChange={(event) => setUsername(event.target.value)} />
      <input
        type="password"
        value={password}
        onChange={(event) => setPassword(event.target.value)}
      />
      {error && <p>{error}</p>}
      <button type="submit">Log in</button>
    </form>
  );
}
```

The component accepts a password it checks in the browser, ships demo admin credentials in the bundle, stores a long-lived token in `localStorage`, and never expires or revokes the session.

## Fixed

```jsx
// src/auth/AuthProvider.jsx
import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [session, setSession] = useState(null);
  const [loading, setLoading] = useState(true);

  const refreshSession = useCallback(async () => {
    const response = await fetch('/api/session', { credentials: 'include' });
    if (!response.ok) {
      setSession(null);
      return;
    }
    const body = await response.json();
    setSession({ expiresAt: body.expiresAt });
  }, []);

  useEffect(() => {
    refreshSession().finally(() => setLoading(false));
  }, [refreshSession]);

  useEffect(() => {
    if (!session) return undefined;
    const remaining = Date.parse(session.expiresAt) - Date.now();
    if (remaining <= 0) {
      setSession(null);
      return undefined;
    }
    const timer = setTimeout(() => setSession(null), remaining);
    return () => clearTimeout(timer);
  }, [session]);

  const logout = useCallback(async () => {
    await fetch('/api/logout', { method: 'POST', credentials: 'include' });
    setSession(null);
  }, []);

  const value = useMemo(
    () => ({ session, loading, setSession, logout }),
    [session, loading, setSession, logout],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  return useContext(AuthContext);
}
```

```jsx
// src/pages/Login.jsx
import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '../auth/AuthProvider.jsx';

export default function Login() {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const { setSession } = useAuth();
  const navigate = useNavigate();

  async function handleSubmit(event) {
    event.preventDefault();

    const response = await fetch('/api/login', {
      method: 'POST',
      credentials: 'include',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ username, password }),
    });
    if (!response.ok) {
      setError('Invalid username or password');
      return;
    }

    const body = await response.json();
    setSession({ expiresAt: body.expiresAt });
    navigate('/dashboard');
  }

  return (
    <form onSubmit={handleSubmit}>
      <input
        value={username}
        onChange={(event) => setUsername(event.target.value)}
        autoComplete="username"
      />
      <input
        type="password"
        value={password}
        onChange={(event) => setPassword(event.target.value)}
        autoComplete="current-password"
      />
      {error && <p role="alert">{error}</p>}
      <button type="submit">Log in</button>
    </form>
  );
}
```

## Why it is fixed

The fixed component sends credentials to the server and shows an error on any non-2xx response, so password validation happens on the server and no demo credentials or client-side password comparison exist in the bundle. The server issues an `HttpOnly`, `Secure` session cookie on login, which JavaScript cannot read, so the token no longer sits in `localStorage` where a script or extension can take it. The provider holds session state in memory, calls `/api/session` with `credentials: 'include'` on load, and schedules `setSession(null)` at the server-provided `expiresAt` time. Logout posts to `/api/logout` so the server invalidates the session and then clears local state. The expiry timer and the state reset are user experience changes only: the server still validates every session and rejects an expired or logged-out cookie, and the client does not claim to enforce that rule.

## Test idea

Try to log in with `admin` and `demo1234` and expect the `Invalid username or password` alert and a `401` from `POST /api/login`. Log in with a valid account and expect `200`, a `Set-Cookie` session cookie with `HttpOnly` and `Secure`, and the dashboard to render. Confirm `localStorage` has no session entry. Set the server session lifetime to one minute, stay on a protected page, and expect the UI to return to the login route shortly after `expiresAt`. Reload the page after logout and expect `/api/session` to answer `401` and the login form to render, while `GET /api/orders` with the old cookie value returns `401`.
