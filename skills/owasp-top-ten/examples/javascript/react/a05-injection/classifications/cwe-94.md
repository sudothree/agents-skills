# A05:2025 Injection: CWE-94 Improper Control of Generation of Code ('Code Injection')

Reference: [CWE-94](../../../../../references/a05-injection/classifications/cwe-94.md)

## Vulnerable

```jsx
import { useEffect } from 'react';

export function ChartEmbed({ code }) {
  useEffect(() => {
    const script = document.createElement('script');
    script.text = code;
    document.body.appendChild(script);
    return () => {
      script.remove();
    };
  }, [code]);

  return <div id="chart" />;
}
```

The `code` prop comes from the embed query parameter and becomes the text of a script element, so the browser compiles the string as JavaScript and runs it in the page instead of reading it as data.

## Fixed

```jsx
import { useEffect, useRef } from 'react';

const chartRenderers = new Map([
  ['bars', (element) => {
    element.textContent = 'bar chart';
  }],
  ['line', (element) => {
    element.textContent = 'line chart';
  }],
]);

export function ChartEmbed({ kind }) {
  const ref = useRef(null);

  useEffect(() => {
    const render = chartRenderers.get(kind);
    if (ref.current && render) {
      render(ref.current);
    }
  }, [kind]);

  return <div id="chart" ref={ref} />;
}
```

## Why it is fixed

The script element creation is removed, so no string is compiled as code and no generated program is appended to the document. The `kind` value selects one renderer from the fixed `chartRenderers` map and the matching function writes `textContent` to the chart element, so an unknown value renders nothing and cannot run a statement. The server still validates the stored embed kind before it returns the chart configuration.

## Test idea

Render the vulnerable component with `code="window.__injected = true"` and expect a `script` element in the document and `window.__injected` equal to `true`. Render the fixed component with `kind="window.__injected = true"` and expect no `script` element and `window.__injected` still `undefined`. Render with `kind="bars"` and expect the chart element text to be `bar chart`.
