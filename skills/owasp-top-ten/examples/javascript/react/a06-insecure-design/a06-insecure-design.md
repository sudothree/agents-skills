# A06 React Example: Insecure Design

Reference: [A06 Insecure Design](../../../../references/a06-insecure-design/a06-insecure-design.md)

## Vulnerable

The checkout component reads the role and cart from `localStorage`, computes the total in the browser, and posts the price and target status to the server.

```jsx
import { useState } from 'react';

export function Checkout() {
  const cart = JSON.parse(localStorage.getItem('cart') ?? '{"items":[]}');
  const role = localStorage.getItem('role');
  const [status, setStatus] = useState('draft');

  const totalCents = cart.items.reduce(
    (sum, item) => sum + item.priceCents * item.quantity,
    0,
  );

  async function pay() {
    const response = await fetch('/api/orders', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        items: cart.items,
        totalCents,
        status: 'paid',
        role,
      }),
    });
    setStatus(response.ok ? 'paid' : 'error');
  }

  return (
    <section>
      <h1>Checkout</h1>
      <p>Total: {(totalCents / 100).toFixed(2)}</p>
      {role === 'admin' && (
        <a href="/admin/refunds">Review refunds</a>
      )}
      <button onClick={pay} disabled={status === 'paid'}>
        Pay
      </button>
    </section>
  );
}
```

A caller can edit the stored cart and role, send a one cent total, and mark the order paid without completing earlier steps.

## Fixed

The component takes the cart, total, and permissions from the server loader, submits only an identifier and action, and treats the interface as display only.

```jsx
import { useState } from 'react';
import { useLoaderData, useNavigate } from 'react-router-dom';

export function Checkout() {
  const { cart, totalCents, canPay, canReviewRefunds } = useLoaderData();
  const [error, setError] = useState(null);
  const navigate = useNavigate();

  async function pay() {
    // the request names only the cart and the action; the server checks the rest
    const response = await fetch(`/api/carts/${cart.id}/pay`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ action: 'pay' }),
    });

    if (response.status === 401) {
      navigate('/login');
      return;
    }
    if (!response.ok) {
      setError('Payment could not be completed.');
      return;
    }
    navigate(`/orders/${cart.id}`);
  }

  return (
    <section>
      <h1>Checkout</h1>
      <p>Total: {(totalCents / 100).toFixed(2)}</p>
      <button onClick={pay} disabled={!canPay}>
        Pay
      </button>
      {canReviewRefunds && <a href="/admin/refunds">Review refunds</a>}
      {error && <p role="alert">{error}</p>}
    </section>
  );
}
```

## Why it is fixed

The component reads the cart, total, and capabilities from the server loader instead of `localStorage`, so editing browser storage does not change what it displays or submits. The payment request sends only `{ action: 'pay' }` for the cart id, leaving ownership, pricing, the workflow step, and the rate limit to the server. Disabling the button and hiding the refunds link are usability decisions, not controls: the server still verifies the session, recomputes the total from stored cart lines, checks the transition, and returns 401, 403, or 409 when the browser is bypassed.

## Test idea

Set `localStorage.setItem('role', 'admin')` and `localStorage.setItem('cart', '{"items":[{"priceCents":1,"quantity":1}]}')`, then load the fixed checkout as a customer. Expect the rendered total and the refunds link to come from the loader, not from the edited storage, and selecting Pay to send a body containing only `{"action":"pay"}` to `/api/carts/12/pay`. Send the same request directly without a session and expect 401. Send it for a cart owned by another user and expect 404. Send `POST /api/carts/12/pay` for an open cart and expect 409 with no charge. On the vulnerable component the request body includes `totalCents: 1` and `status: "paid"`.
