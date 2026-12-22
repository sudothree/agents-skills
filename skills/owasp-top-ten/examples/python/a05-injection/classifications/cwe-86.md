# A05:2025 Injection: CWE-86 Improper Neutralization of Invalid Characters in Identifiers in Web Pages

Reference: [CWE-86](../../../../references/a05-injection/classifications/cwe-86.md)

## Vulnerable

```python
from flask import Flask, request
from markupsafe import escape

app = Flask(__name__)

PAGE = "<section id=%s data-share=%s><h2>Shared note</h2></section>"


@app.get("/share")
def share():
    label = str(escape(request.args.get("label", "")))

    return PAGE % (label, label)
```

The label is escaped and then written as an unquoted attribute, so a space ends the `id` value and the rest of the input becomes further attributes on the element.

## Fixed

```python
import re

from flask import Flask, request, render_template

app = Flask(__name__)

NON_ID = re.compile(r"[^a-z0-9]+")


def share_id(label: str) -> str:
    """Build the identifier on the server so the request cannot choose it."""
    slug = NON_ID.sub("-", label.lower()).strip("-")

    return f"share-{slug}" if slug else "share-note"


@app.get("/share")
def share():
    return render_template("share.html", share_id=share_id(request.args.get("label", "")))
```

```jinja
<section id="{{ share_id }}" data-share="{{ share_id }}"><h2>Shared note</h2></section>
```

## Why it is fixed

`share_id` keeps only lowercase letters, digits, and single dashes, so the value is a valid identifier with no space, quote, or `>` that could end the attribute. The Jinja2 template quotes `id` and `data-share`, which means the escaped value stays inside the attribute even if the slug pattern changes later. Client code reads the same server-generated id, so a request value never reaches a selector or an attribute unquoted.

## Test idea

Request `/share?label=guest%20onmouseover%3Dalert(1)` and assert the fixed page contains `id="share-guest-onmouseover-alert-1"` and no `onmouseover` attribute, while the vulnerable page renders `id=guest onmouseover=alert(1)` and the handler fires on hover.
