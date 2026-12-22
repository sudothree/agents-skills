# A10 Python Example: Mishandling of Exceptional Conditions

## Vulnerable

```python
@app.post("/invoices/<int:invoice_id>/pay")
def pay_invoice(invoice_id: int):
    amount = 0
    try:
        amount = int(request.args["amount"])
    except (KeyError, ValueError):
        pass  # ignored: amount stays 0

    mode = request.args.get("mode", "")
    match mode:
        case "standard":
            allowed = True
        case _:
            allowed = True  # unknown mode fails open
    if not allowed:
        return jsonify(error="forbidden"), 403

    conn = db.connection()
    try:
        conn.execute(
            "UPDATE invoices SET paid = true, amount = %s WHERE id = %s",
            (amount, invoice_id),
        )
        conn.commit()
    except Exception as exc:
        return jsonify(error=str(exc)), 500
    return "", 204
```

## Fixed

```python
class BadInput(Exception):
    pass

class NotFound(Exception):
    pass

def write_error(request_id: str, err: Exception):
    if isinstance(err, BadInput):
        status, message = 400, "invalid request"
    elif isinstance(err, NotFound):
        status, message = 404, "not found"
    else:
        status, message = 500, "internal error"
    app.logger.error(
        "request failed",
        extra={"request_id": request_id, "status": status, "error": repr(err)},
    )
    return jsonify(error=f"{message} ({request_id})"), status

@app.post("/invoices/<int:invoice_id>/pay")
def pay_invoice(invoice_id: int):
    request_id = g.request_id
    try:
        amount = int(request.args["amount"])
    except (KeyError, TypeError, ValueError):
        return write_error(request_id, BadInput("missing or invalid amount"))
    if amount <= 0:
        return write_error(request_id, BadInput("amount must be positive"))

    mode = request.args.get("mode")
    if mode not in {"standard", "installment"}:
        return write_error(request_id, BadInput("unknown mode"))

    conn = db.connection()
    try:
        cur = conn.execute(
            "UPDATE invoices SET paid = true, amount = %s WHERE id = %s",
            (amount, invoice_id),
        )
        if cur.rowcount != 1:
            raise NotFound("invoice missing")
        conn.commit()
    except Exception as exc:
        try:
            conn.rollback()
        except Exception as rollback_exc:
            app.logger.error(
                "rollback failed",
                extra={"request_id": request_id, "error": repr(rollback_exc)},
            )
        return write_error(request_id, exc)
    return "", 204
```

## Why it is fixed

Every parse and write failure is checked, and a missing amount or unknown mode rejects instead of taking a permissive default. Rollback runs on every exception path and its error is logged. `write_error` maps known exceptions to safe statuses and messages, logs the detail server-side, and adds the correlation ID. The client never sees the raw error or a partial state.

## Test idea

Call with no `amount`, with `amount=abc`, with `mode=unknown`, and with a valid amount. Expect 400 for the first three with a correlation ID and a logged error, and no database change. Force a failure after the update and assert the invoice stays unpaid and the rollback error path is covered.
