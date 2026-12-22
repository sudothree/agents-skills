# A01 Python Example: Broken Access Control

## Vulnerable

```python
@app.get("/orders/<int:order_id>")
def get_order(order_id: int):
    with db.cursor() as cur:
        cur.execute(
            "SELECT id, user_id, total_cents FROM orders WHERE id = %s",
            (order_id,),
        )
        row = cur.fetchone()
    if row is None:
        return jsonify(error="not found"), 404
    return jsonify(id=row[0], user_id=row[1], total_cents=row[2])
```

Any authenticated caller can read any order by changing `order_id`.

## Fixed

```python
@app.get("/orders/<int:order_id>")
def get_order(order_id: int):
    user_id = g.user_id
    with db.cursor() as cur:
        cur.execute(
            "SELECT id, user_id, total_cents FROM orders"
            " WHERE id = %s AND user_id = %s",
            (order_id, user_id),
        )
        row = cur.fetchone()
    if row is None:
        app.logger.warning(
            "order access denied or missing",
            extra={"order_id": order_id, "user_id": user_id},
        )
        return jsonify(error="not found"), 404
    return jsonify(id=row[0], user_id=row[1], total_cents=row[2])
```

## Why it is fixed

The caller comes from verified session state set by authentication middleware, not from the request body. The query itself carries the ownership predicate, so the row never leaves the database for another user. A missing row and a row owned by someone else produce the same 404, and the denial is logged for alerting.

## Test idea

Use the Flask test client as user A to request an order owned by user B. Expect 404, no order body, and one warning log with `order_id` and `user_id`. Request it as user B and expect 200.
