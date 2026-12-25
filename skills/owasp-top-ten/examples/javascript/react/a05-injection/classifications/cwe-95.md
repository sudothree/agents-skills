# A05:2025 Injection: CWE-95 Improper Neutralization of Directives in Dynamically Evaluated Code ('Eval Injection')

Reference: [CWE-95](../../../../../references/a05-injection/classifications/cwe-95.md)

## Vulnerable

```jsx
import { useEffect } from 'react';

export function AutoRefresh({ action, delayMs = 5000 }) {
  useEffect(() => {
    const timer = window.setTimeout(action, Number(delayMs));
    return () => window.clearTimeout(timer);
  }, [action, delayMs]);

  return <p>Auto refresh enabled</p>;
}
```

The `action` prop is a string from the query parameter, and a string argument to `setTimeout` is compiled and run by the browser, so statements in it execute instead of being treated as data.

## Fixed

```jsx
import { useEffect } from 'react';

const refreshActions = new Map([
  ['reload', () => window.location.reload()],
  ['noop', () => {}],
]);

export function AutoRefresh({ action = 'noop', delayMs = 5000 }) {
  useEffect(() => {
    const run = refreshActions.get(action);
    const delay = Number(delayMs);
    if (!run || !Number.isFinite(delay) || delay < 0 || delay > 60000) {
      return undefined;
    }

    const timer = window.setTimeout(run, delay);
    return () => window.clearTimeout(timer);
  }, [action, delayMs]);

  return <p>Auto refresh enabled</p>;
}
```

## Why it is fixed

A string argument to `setTimeout` is a dynamic evaluation primitive, so the fixed component never passes a string: it maps the request action name to a fixed function and passes that function reference, which the browser schedules without compiling text. An unknown name has no function in the map and schedules no timer, and the delay is parsed as a number and bounded. The server still validates the stored action name before rendering the page.

## Test idea

Render the vulnerable component with `action="window.__fired = true"` and `delayMs={0}` and expect `window.__fired` to become `true` after the timer fires. Render the fixed component with the same props and expect `window.__fired` to stay `undefined` and no timer to be scheduled. Render the fixed component with `action="noop"` and `delayMs={0}` and expect `Auto refresh enabled` with no script evaluation.
