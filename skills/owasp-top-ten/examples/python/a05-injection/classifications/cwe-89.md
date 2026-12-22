# A05:2025 Injection: CWE-89 Improper Neutralization of Special Elements used in an SQL Command

Reference: [CWE-89](../../../../references/a05-injection/classifications/cwe-89.md)

## Vulnerable

```python
@app.get("/orders")
def orders():
    status = request.args.get("status", "open")

    with db.cursor() as cur:
        cur.execute(
            f"SELECT id, total FROM orders WHERE status = '{status}'"
        )
        rows = cur.fetchall()

    return jsonify(rows=rows)
```

## Fixed

```python
@app.get("/orders")
def orders():
    status = request.args.get("status", "open")

    try:
        with db.cursor() as cur:
            cur.execute(
                "SELECT id, total FROM orders WHERE status = %s",
                (status,),
            )
            rows = cur.fetchall()
    except DatabaseError:
        app.logger.exception("order lookup failed")
        return jsonify(error="internal error"), 500

    return jsonify(rows=rows)
```

## Why it is fixed

`psycopg` sends the statement and the value separately through the `%s` placeholder, so the value is parsed as a literal even when it contains a quote or a comment. The vulnerable version builds the statement with an f-string, so `open' OR '1'='1` closes the literal and makes the predicate true for every row. The tuple form `(status,)` is required: passing a bare string makes the driver treat each character as a parameter and fails. Database errors are logged with detail and returned as a generic message.

## Test idea

Send `status = open' OR '1'='1` and assert zero rows come back and the response contains no SQL error text. Send `status = open'; DROP TABLE orders; --` and assert the table still exists and the response is 200 with zero rows. Send `status = open` and assert only open orders are returned.
