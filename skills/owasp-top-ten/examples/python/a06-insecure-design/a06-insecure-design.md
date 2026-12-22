# A06 Python Example: Insecure Design

## Vulnerable

```python
@app.post("/refunds")
def refund():
    data = request.get_json()
    # trusts the client and has no limit, idempotency, or state check
    payments.refund(
        order_id=data["order_id"],
        amount_cents=data["amount_cents"],
    )
    return "", 204
```

A caller can refund any amount repeatedly for an order they may not own.

## Fixed

```python
@app.post("/refunds")
def refund():
    user_id = g.user_id
    idempotency_key = request.headers.get("Idempotency-Key")
    if not idempotency_key:
        return jsonify(error="idempotency key required"), 400
    if not refund_limiter.allow(user_id):
        return jsonify(error="too many requests"), 429

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error="bad request"), 400
    order_id = data.get("order_id")
    if type(order_id) is not int:
        return jsonify(error="bad request"), 400

    order = orders.get_for_user(order_id, user_id)
    if order is None or order.status != "delivered":
        return jsonify(error="refund not available"), 409

    try:
        payments.refund_once(order.id, order.total_cents, idempotency_key)
    except PaymentError:
        app.logger.exception("refund failed", extra={"order_id": order.id})
        return jsonify(error="refund failed"), 500
    return "", 204
```

## Why it is fixed

The refund amount comes from the stored order, not the request, so the client chooses only the target order. The design requires ownership, a valid order state, a per-user rate limit, and an idempotency key so retries cannot pay twice. A missing state or unknown precondition returns a conflict instead of continuing.

## Test idea

Post a refund with a larger `amount_cents` and assert the stored amount is used. Post the same `Idempotency-Key` twice and assert one refund. Post for an order owned by another user and assert 404 or 409 with no payment call. Exceed the limiter and assert 429.
