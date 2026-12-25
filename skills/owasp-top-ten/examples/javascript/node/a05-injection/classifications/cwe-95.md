# A05:2025 Injection: CWE-95 Improper Neutralization of Directives in Dynamically Evaluated Code ('Eval Injection')

Reference: [CWE-95](../../../../../references/a05-injection/classifications/cwe-95.md)

## Vulnerable

```js
import express from 'express';
import pino from 'pino';

const logger = pino({ name: 'quote' });
const router = express.Router();

router.get('/quote', (req, res) => {
  const formula = String(req.query.formula ?? '0');
  const total = eval(formula);
  res.json({ total });
});
```

The request value is passed straight to `eval`, so directives and expressions inside the formula run as JavaScript in the application's context.

## Fixed

```js
import express from 'express';
import pino from 'pino';

const logger = pino({ name: 'quote' });
const router = express.Router();

const formulaPattern = /^(\d+(?:\.\d+)?)\s*([+\-*/])\s*(\d+(?:\.\d+)?)$/;

const operations = new Map([
  ['+', (a, b) => a + b],
  ['-', (a, b) => a - b],
  ['*', (a, b) => a * b],
  ['/', (a, b) => (b === 0 ? null : a / b)],
]);

router.get('/quote', (req, res) => {
  const formula = String(req.query.formula ?? '');
  const match = formulaPattern.exec(formula);
  if (!match) {
    return res.status(400).json({ error: 'invalid formula' });
  }

  const [, left, operator, right] = match;
  const total = operations.get(operator)(Number(left), Number(right));
  if (total === null) {
    return res.status(400).json({ error: 'invalid formula' });
  }
  res.json({ total });
});
```

## Why it is fixed

There is no `eval` left: the handler parses the value with a parser for the small arithmetic grammar it accepts, so `process.exit(1)` or a function call fails the pattern and returns 400 instead of running. The operator selects one function from the fixed `operations` map and the two numbers are parsed with `Number`, which keeps the computation inside addition, subtraction, multiplication, and non-zero division. An unknown shape or a division by zero returns the same generic error.

## Test idea

Send `GET /quote?formula=process.exit(1)` and expect the vulnerable handler to exit the process and the fixed handler to return 400 with `{"error":"invalid formula"}`. Send `GET /quote?formula=2%2B3` and expect `{"total":5}`. Send `GET /quote?formula=1%2F0` and expect 400 with `{"error":"invalid formula"}`.
