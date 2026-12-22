# A05:2025 Injection: CWE-79 Improper Neutralization of Input During Web Page Generation

Reference: [CWE-79](../../../../references/a05-injection/classifications/cwe-79.md)

## Vulnerable

```python
@app.get("/greet")
def greet():
    name = request.args.get("name", "")

    return "<p>Hello " + name + "</p>"
```

## Fixed

```python
from markupsafe import escape

@app.get("/greet")
def greet():
    name = request.args.get("name", "")

    return f"<p>Hello {escape(name)}</p>"
```

## Why it is fixed

`markupsafe.escape` replaces `<`, `>`, `&`, `"`, and `'` with entities before the value is placed in the string, so the browser sees text instead of markup. The escaped result is a `Markup` object, which Flask writes without a second escaping pass and without unescaping. The vulnerable version concatenates the request value directly, so a closing tag and a `script` element in `name` become part of the page. No `|safe` filter or `Markup(...)` wrapper is applied to request data.

## Test idea

Send `name = </p><script>alert(1)</script>` and assert the body contains `&lt;script&gt;` and no `<script>` element. Send `name = "><img src=x onerror=alert(1)>` and assert the quote is returned as `&#34;` and no `onerror` attribute is present. Send `name = ada` and assert the body contains `<p>Hello ada</p>`.
