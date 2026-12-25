# A08 React Example: Software or Data Integrity Failures

Reference: [A08 Software or Data Integrity Failures](../../../../references/a08-software-or-data-integrity-failures/a08-software-or-data-integrity-failures.md)

## Vulnerable

The checkout component injects the partner's script from an unversioned URL with no integrity attribute, embeds the partner frame without `sandbox`, and accepts a `checkout:result` message from any origin.

```jsx
// src/components/CheckoutWidget.jsx
import { useEffect } from 'react';

export function CheckoutWidget({ onResult }) {
  useEffect(() => {
    const script = document.createElement('script');
    script.src = 'https://widgets.payments-partner.example/checkout.js';
    document.body.appendChild(script);

    const onMessage = (event) => {
      if (event.data?.type === 'checkout:result') {
        onResult(event.data.payload);
      }
    };
    window.addEventListener('message', onMessage);
    return () => window.removeEventListener('message', onMessage);
  }, [onResult]);

  return (
    <iframe
      title="Checkout"
      src="https://widgets.payments-partner.example/frame.html"
      width="360"
      height="520"
    />
  );
}
```

Whoever controls that host, or anyone who can post a message at the page, can run script inside the app's origin and report a result the page treats as a completed payment.

## Fixed

```jsx
// src/components/CheckoutWidget.jsx
import { useEffect, useRef } from 'react';

const WIDGET_ORIGIN = 'https://widgets.payments-partner.example';
const WIDGET_VERSION = '3.2.0';
const WIDGET_SRI =
  'sha384-MO7iGdNAXmyzoYtg8HhL4RCrZjAo1KqYQOu8ARGri4OxXW2rUXtDbipDUyRVCRpO';

function parseCheckoutResult(data) {
  if (typeof data !== 'object' || data === null) {
    return null;
  }
  if (data.type !== 'checkout:result') {
    return null;
  }
  const { reference, status } = data.payload ?? {};
  if (typeof reference !== 'string' || !/^pay_[A-Za-z0-9]{1,40}$/.test(reference)) {
    return null;
  }
  if (status !== 'paid' && status !== 'declined') {
    return null;
  }
  return { reference, status };
}

export function CheckoutWidget({ onResult }) {
  const frameRef = useRef(null);

  useEffect(() => {
    const script = document.createElement('script');
    script.src = `${WIDGET_ORIGIN}/v${WIDGET_VERSION}/checkout.js`;
    script.integrity = WIDGET_SRI;
    script.crossOrigin = 'anonymous';
    script.async = true;
    document.body.appendChild(script);

    const onMessage = (event) => {
      if (event.origin !== WIDGET_ORIGIN) {
        return;
      }
      if (event.source !== frameRef.current?.contentWindow) {
        return;
      }
      const result = parseCheckoutResult(event.data);
      if (result === null) {
        return;
      }
      onResult(result);
    };
    window.addEventListener('message', onMessage);

    return () => {
      window.removeEventListener('message', onMessage);
      script.remove();
    };
  }, [onResult]);

  return (
    <iframe
      ref={frameRef}
      title="Checkout"
      src={`${WIDGET_ORIGIN}/v${WIDGET_VERSION}/frame.html`}
      width="360"
      height="520"
      sandbox="allow-scripts allow-forms"
      referrerPolicy="no-referrer"
    />
  );
}
```

## Why it is fixed

The script URL carries the version, so a rebuilt file is a different URL, and the `integrity` attribute with `crossOrigin="anonymous"` makes the browser refuse to execute bytes whose digest does not match the reviewed hash for that release. The frame is sandboxed without `allow-same-origin`, so it runs in an opaque origin instead of the app's origin. The message handler now ignores anything whose `origin` is not the partner host and anything that did not come from the frame the component rendered, then keeps only a `pay_` reference and a `paid` or `declined` status. None of this is an access control: the page is not a trusted place to decide that an order is paid. The order total is still computed and stored on the server, and the server verifies the payment reference with the provider before it marks the order paid, whatever the browser reported. Self-hosting the widget in the app bundle removes the third-party host from the trust boundary entirely.

## Test idea

On the vulnerable build, open the checkout page and run `window.postMessage({ type: 'checkout:result', payload: { reference: 'pay_1', status: 'paid' } }, '*')` from the page console. Expect the `onResult` callback to run once. On the fixed build, the same call leaves `onResult` at zero calls because `event.origin` is the app's origin, not the widget host, and `event.source` is the window, not the frame. Then change the `integrity` value of the injected script in the fixed build and reload: expect the browser to refuse the script with an integrity error and the widget not to mount. Finally, on the fixed build, open the app with the widget host and send a message with an extra `payload.admin: true` field: expect it to be ignored and no state change beyond an `onResult` with `{ reference, status }`.
