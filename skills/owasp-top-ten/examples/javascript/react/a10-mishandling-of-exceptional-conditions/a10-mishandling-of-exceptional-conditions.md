# A10 React Example: Mishandling of Exceptional Conditions

Reference: [A10 Mishandling of Exceptional Conditions](../../../../references/a10-mishandling-of-exceptional-conditions/a10-mishandling-of-exceptional-conditions.md)

## Vulnerable

The transfer route renders before any data exists, has no error boundary, never checks `response.ok`, falls through a switch case when deciding who may approve, and puts raw exception detail into the page.

```jsx
// src/routes/TransferPage.jsx
import { useEffect, useState } from 'react';
import { useParams } from 'react-router';

function canApprove(mode) {
  let allowed = false;
  switch (mode) {
    case 'readonly':
      allowed = false; // no break: falls through to the granting case
    case 'approver':
      allowed = true;
      break;
  }
  return allowed;
}

export default function TransferPage() {
  const { id } = useParams();
  const [transfer, setTransfer] = useState(null);
  const [message, setMessage] = useState('');

  useEffect(() => {
    fetch(`/api/transfers/${id}`)
      .then((response) => response.json())
      .then((data) => setTransfer(data)); // response.ok is never checked
  }, [id]);

  async function approve() {
    if (!canApprove(transfer.mode)) {
      setMessage('Not allowed.');
      return;
    }
    try {
      const response = await fetch(`/api/transfers/${id}/approve`, { method: 'POST' });
      setMessage(`Approved: ${await response.text()}`); // error body shown as success
    } catch (error) {
      setMessage(error.stack); // internal detail rendered into the page
    }
  }

  return (
    <>
      <h1>Transfer {transfer.id}</h1>
      <button onClick={approve}>Approve</button>
      <p role="status">{message}</p>
    </>
  );
}
```

```jsx
// src/main.jsx
import { createRoot } from 'react-dom/client';
import { BrowserRouter } from 'react-router';
import App from './App.jsx';

createRoot(document.getElementById('root')).render(
  <BrowserRouter>
    <App />
  </BrowserRouter>,
);
```

The first render throws on `transfer.id` because `transfer` is `null`, there is no error boundary, so the whole React tree unmounts and the page goes blank. An error response body from the API is stored as if it were a transfer, a `readonly` mode falls into the `approver` case, and the stack from a failed request is printed in the page.

## Fixed

```jsx
// src/components/ErrorBoundary.jsx
import { Component } from 'react';

export class ErrorBoundary extends Component {
  state = { failed: false };

  static getDerivedStateFromError() {
    return { failed: true };
  }

  componentDidCatch() {
    // count the failure; no error text, stack, or user data is sent
  }

  render() {
    if (this.state.failed) {
      return (
        <p role="alert">
          Something went wrong. Reload the page or contact support.
        </p>
      );
    }
    return this.props.children;
  }
}
```

```jsx
// src/main.jsx
import { createRoot } from 'react-dom/client';
import { BrowserRouter } from 'react-router';
import App from './App.jsx';
import { ErrorBoundary } from './components/ErrorBoundary.jsx';

const container = document.getElementById('root');
if (container === null) {
  throw new Error('root element missing');
}

createRoot(container, {
  onUncaughtError: () => {
    // a render error reached the boundary, which shows the fixed message
  },
}).render(
  <ErrorBoundary>
    <BrowserRouter>
      <App />
    </BrowserRouter>
  </ErrorBoundary>,
);
```

```jsx
// src/routes/TransferPage.jsx
import { useEffect, useState } from 'react';
import { useParams } from 'react-router';

function canApprove(mode) {
  switch (mode) {
    case 'approver':
      return true;
    case 'readonly':
      return false;
    default:
      return false; // an unknown or missing mode denies
  }
}

export default function TransferPage() {
  const { id } = useParams();
  const [transfer, setTransfer] = useState(null);
  const [status, setStatus] = useState('loading');
  const [message, setMessage] = useState('');

  useEffect(() => {
    const controller = new AbortController();

    async function load() {
      try {
        const response = await fetch(`/api/transfers/${id}`, { signal: controller.signal });
        if (response.status === 404) {
          setStatus('missing');
          return;
        }
        if (!response.ok) {
          setStatus('failed');
          return;
        }
        const data = await response.json();
        if (data === null || typeof data !== 'object' || typeof data.id !== 'string') {
          setStatus('failed');
          return;
        }
        setTransfer(data);
        setStatus('ready');
      } catch (error) {
        if (error.name !== 'AbortError') {
          setStatus('failed');
        }
      }
    }

    load();
    return () => controller.abort();
  }, [id]);

  async function approve() {
    if (transfer === null || !canApprove(transfer.mode)) {
      setMessage('This action is not available.');
      return;
    }
    try {
      const response = await fetch(`/api/transfers/${id}/approve`, {
        method: 'POST',
        signal: AbortSignal.timeout(10000),
      });
      if (!response.ok) {
        setMessage('The approval could not be completed. Try again.');
        return;
      }
      setMessage('Approval submitted.');
    } catch {
      setMessage('The approval could not be completed. Try again.');
    }
  }

  if (status === 'loading') {
    return <p>Loading transfer.</p>;
  }
  if (status === 'missing') {
    return <p>Transfer not found.</p>;
  }
  if (status === 'failed') {
    return <p>Transfer details are unavailable.</p>;
  }

  return (
    <>
      <h1>Transfer {transfer.id}</h1>
      <button onClick={approve}>Approve</button>
      <p role="status">{message}</p>
    </>
  );
}
```

## Why it is fixed

Nothing is dereferenced before it is known: the component renders an explicit loading state, checks `response.ok` and the payload shape before storing data, and returns a fixed unavailable message for any other outcome. The decision switch ends every case with a `return` and has a `default` that denies an unknown or missing mode, so a `readonly` transfer can no longer reach the approve path. The effect returns an `AbortController` cleanup and ignores the abort error, and each request carries a timeout so a stuck call cannot leave the UI in an unknown state. A render failure that still escapes is caught by `ErrorBoundary`, and the React 19 `onUncaughtError` hook records the event, so the user sees `Something went wrong.` instead of a blank page. This component only decides what to show; the server still re-checks the caller's role, the transfer state, and the amount, and the browser cannot enforce that check.

## Test idea

Open `/transfers/42` while `/api/transfers/42` responds 500 with a JSON body. Expect the page text `Transfer details are unavailable.`, no `TypeError` in the console, and no stack or server text in the DOM. Respond 404 and expect `Transfer not found.`. Respond 200 with `{ "id": 42, "mode": "readonly" }` (an id that is not a string, so the shape check fails) and expect `Transfer details are unavailable.`. Respond 200 with `{ "id": "42", "mode": "readonly" }`, click `Approve`, and expect `This action is not available.` with no request sent. Respond 200 with `{ "id": "42", "mode": "approver" }`, make the approve endpoint return 403, and click `Approve` to expect `The approval could not be completed. Try again.`. Then render a child that throws and expect the boundary text `Something went wrong. Reload the page or contact support.`.
