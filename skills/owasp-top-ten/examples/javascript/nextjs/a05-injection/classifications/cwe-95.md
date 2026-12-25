# A05:2025 Injection: CWE-95 Improper Neutralization of Directives in Dynamically Evaluated Code ('Eval Injection')

Reference: [CWE-95](../../../../../references/a05-injection/classifications/cwe-95.md)

## Vulnerable

```js
// app/api/shipping/route.js
export async function POST(request) {
  const { weight, expression } = await request.json();
  const cost = new Function('weight', 'return ' + expression)(Number(weight));
  return Response.json({ cost });
}
```

The request value is passed as the body of `new Function`, so a directive or expression in it runs as JavaScript in the server process.

## Fixed

```js
// app/api/shipping/route.js
const weightTiers = [
  { max: 1, cost: 4 },
  { max: 5, cost: 7 },
  { max: 20, cost: 12 },
];

export async function POST(request) {
  const { weight } = await request.json();
  const value = Number(weight);
  if (!Number.isFinite(value) || value <= 0 || value > 20) {
    return Response.json({ error: 'invalid weight' }, { status: 400 });
  }

  const tier = weightTiers.find((entry) => value <= entry.max);
  return Response.json({ cost: tier.cost });
}
```

## Why it is fixed

The evaluation primitive is removed: the handler parses `weight` with `Number`, rejects a value outside the accepted range with 400, and looks up a cost in a fixed table of tiers. A request field named `expression` is never evaluated, so `process.exit(1)` or a function call is ignored rather than compiled. The response shape stays `{ cost }` with a numeric cost from the tier table.

## Test idea

Send `POST /api/shipping` with `{"weight":2,"expression":"process.exit(1)"}` and expect the vulnerable handler to exit the process and the fixed handler to return 200 with `{"cost":7}`. Send `{"weight":25}` and expect 400 with `{"error":"invalid weight"}`. Send `{"weight":1}` and expect `{"cost":4}`.
