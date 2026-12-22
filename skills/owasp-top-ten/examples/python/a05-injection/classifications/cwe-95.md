# A05:2025 Injection: CWE-95 Improper Neutralization of Directives in Dynamically Evaluated Code ('Eval Injection')

Reference: [CWE-95](../../../../references/a05-injection/classifications/cwe-95.md)

## Vulnerable

```python
from flask import Flask, request

app = Flask(__name__)

UNIT_PRICE = 2500


@app.get("/quote")
def quote():
    formula = request.args.get("formula", "")

    try:
        total = eval(formula, {"unit_price": UNIT_PRICE, "quantity": 3})
    except Exception:
        return {"error": "invalid formula"}, 400

    return {"total": total}
```

The request value is handed to `eval`, so the caller writes the Python expression that computes the price and can also call any object reachable from the interpreter, including `os.popen`.

## Fixed

```python
from flask import Flask, request

app = Flask(__name__)

UNIT_PRICE = 2500


def list_price(quantity: float) -> float:
    return UNIT_PRICE * quantity


def volume_price(quantity: float) -> float:
    if quantity >= 10:
        return UNIT_PRICE * quantity * 0.9

    return UNIT_PRICE * quantity


PRICE_RULES = {"list": list_price, "volume10": volume_price}


@app.get("/quote")
def quote():
    rule = PRICE_RULES.get(request.args.get("rule", ""))
    if rule is None:
        return {"error": "invalid rule"}, 400

    try:
        quantity = float(request.args.get("quantity", ""))
    except ValueError:
        return {"error": "invalid quantity"}, 400

    if not 0 < quantity <= 1000:
        return {"error": "invalid quantity"}, 400

    return {"total": rule(quantity)}
```

## Why it is fixed

`eval` is gone. The request picks a key in `PRICE_RULES` and a plain function computes the total, so no request text is parsed as Python and no builtin is reachable from the value. An unknown key returns 400 with `invalid rule`, and the quantity is parsed with `float` and bounded before the multiplication, so the discount threshold stays under the pricing code's control.

## Test idea

Send `formula=__import__("os").popen("id").read()` and assert the vulnerable app returns the uid of the worker while the fixed app returns 400 with `{"error":"invalid rule"}` for `rule=__import__`. Send `rule=volume10&quantity=12` and assert `{"total":27000}`.
