# A05:2025 Injection: CWE-80 Improper Neutralization of Script-Related HTML Tags in a Web Page (Basic XSS)

Reference: [CWE-80](../../../../references/a05-injection/classifications/cwe-80.md)

## Vulnerable

```python
import re

from flask import Flask, request
from markupsafe import Markup

app = Flask(__name__)

SCRIPT_BLOCK = re.compile(r"<script[^>]*>.*?</script>", re.I | re.S)


@app.post("/comments")
def create_comment():
    body = request.form.get("body", "")
    cleaned = SCRIPT_BLOCK.sub("", body)

    return Markup("<article>{}</article>".format(cleaned))
```

The view strips `<script>` blocks with a regular expression and marks the remaining text as safe HTML, so a tag it does not know, such as `<iframe>` or `<svg>`, is still rendered as markup and runs script in the page.

## Fixed

```python
from flask import Flask, request, render_template

app = Flask(__name__)


@app.post("/comments")
def create_comment():
    body = request.form.get("body", "")

    return render_template("comment.html", body=body)
```

```jinja
<article>{{ body }}</article>
```

## Why it is fixed

The template keeps a fixed source and Jinja2 autoescapes `body` for the HTML body context, so `<`, `>`, `&`, and quotes reach the browser as entities and no tag the user writes becomes an element. Removing the hand-written filter removes the deny list that a different tag could walk around, and `Markup` is no longer applied to request data. The comment is stored and rendered as text, so the same value is safe in any later template that keeps autoescape on.

## Test idea

Submit `body=<svg><animate onbegin=alert(1) attributeName=x dur=1s>` and assert the fixed response contains `&lt;svg&gt;` and no `<svg` element, while the vulnerable view returns a live `<svg>` element that fires the handler.
