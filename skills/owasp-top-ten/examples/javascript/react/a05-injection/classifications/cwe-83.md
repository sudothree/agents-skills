# A05:2025 Injection: CWE-83 Improper Neutralization of Script in Attributes in a Web Page

Reference: [CWE-83](../../../../../references/a05-injection/classifications/cwe-83.md)

## Vulnerable

```jsx
export function ContinueButton({ nextUrl }) {
  return (
    <button type="button" onClick={() => window.location.assign(nextUrl)}>
      Continue
    </button>
  );
}
```

The `nextUrl` value comes from the `next` query parameter and goes to `window.location.assign` without a scheme check, so `javascript:` or `data:` input runs script instead of navigating.

## Fixed

```jsx
const allowedSchemes = new Set(['http:', 'https:']);

function safeUrl(value) {
  try {
    const url = new URL(value, window.location.origin);
    return allowedSchemes.has(url.protocol) ? url.href : null;
  } catch {
    return null;
  }
}

export function ContinueButton({ nextUrl }) {
  const href = safeUrl(nextUrl);

  if (!href) {
    return <p>Blocked redirect</p>;
  }

  return (
    <button type="button" onClick={() => window.location.assign(href)}>
      Continue
    </button>
  );
}
```

## Why it is fixed

`safeUrl` parses the value with `new URL` and keeps only `http:` and `https:`, so `javascript:alert(1)` and `data:` URLs return `null` and the component renders `Blocked redirect` instead of a button that navigates. No `href` attribute or `on*` handler is built from request data, and the URL is only passed after the scheme check. The server still validates redirect targets before storing or returning them, because a client scheme check can be bypassed by another client.

## Test idea

Render `ContinueButton` with `nextUrl="javascript:alert(1)"` and click it on the vulnerable build; expect the alert to run. Render the fixed component with the same value and expect `Blocked redirect` with no button. Render the fixed component with `nextUrl="https://example.com/home"` and click; expect the page to navigate to `https://example.com/home`.
