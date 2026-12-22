# A05 Python Example: Injection

## Vulnerable

```python
@app.get("/search")
def search():
    q = request.args.get("q", "")

    with db.cursor() as cur:
        cur.execute("SELECT id, name FROM products WHERE name = '" + q + "'")
        rows = cur.fetchall()

    subprocess.run(f"report --filter {q}", shell=True)

    return render_template_string("<li>" + q + "</li>")
```

## Fixed

```python
@app.get("/search")
def search():
    q = request.args.get("q", "")

    try:
        with db.cursor() as cur:
            cur.execute(
                "SELECT id, name FROM products WHERE name = %s",
                (q,),
            )
            items = cur.fetchall()
    except DatabaseError:
        app.logger.exception("product search failed")
        return jsonify(error="internal error"), 500

    subprocess.run(
        ["report", "--filter", q],
        check=True,
        timeout=30,
        capture_output=True,
    )

    return render_template_string(
        "<ul>{% for row in items %}<li>{{ row[1] }}</li>{% endfor %}</ul>",
        items=items,
    )
```

## Why it is fixed

The query binds `q` as a parameter, so the database treats it as data even when it contains quotes or SQL comments. The subprocess receives `q` as one argument with no shell, so metacharacters have no interpreter. The Jinja2 template source is a static string and the product name is interpolated as a value, so both template injection and HTML injection are escaped. Errors are logged with detail and returned as a generic message.

## Test idea

Send `q = ' OR 1=1 --` and assert no product rows come back and no database error is exposed. Send `q = "; touch /tmp/pwned"` and assert the command receives it as a literal argument. Send `q = <script>alert(1)</script>` and assert the rendered HTML contains an escaped entity. Send `q = {{7*7}}` and assert the response contains the literal text, not `49`.
