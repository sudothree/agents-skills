# A05:2025 Injection: CWE-83 Improper Neutralization of Script in Attributes in a Web Page

Reference: [CWE-83](../../../../references/a05-injection/classifications/cwe-83.md)

## Vulnerable

```python
from flask import Flask, request, render_template_string

app = Flask(__name__)

PAGE = '<a class="profile-link" href="{{ link|e }}">Profile</a>'


@app.get("/profile")
def profile():
    link = request.args.get("link", "")

    return render_template_string(PAGE, link=link)
```

The link is HTML-escaped into the `href` attribute, so it cannot close the quotes, but the attribute is a URL and a `javascript:` or `data:` scheme still runs script when the link is followed.

## Fixed

```python
from urllib.parse import urlsplit

from flask import Flask, request, render_template

app = Flask(__name__)


@app.get("/profile")
def profile():
    link = request.args.get("link", "")
    parts = urlsplit(link)

    if parts.scheme not in ("http", "https") or not parts.netloc:
        return {"error": "invalid link"}, 400

    return render_template("profile.html", link=parts.geturl())
```

```jinja
<a class="profile-link" href="{{ link }}">Profile</a>
```

## Why it is fixed

`urlsplit` splits the value and the view requires an `http` or `https` scheme with a host, so `javascript:alert(1)` and `data:text/html,...` are rejected with 400 and never reach the template. Jinja2 still escapes the attribute for the quoted context, so a quote in the path cannot add an event handler. The scheme allowlist is the control that matters here, because a `javascript:` URL executes without any breakout.

## Test idea

Request `/profile?link=javascript:alert(document.cookie)` and assert the fixed view returns 400 with `{"error":"invalid link"}` and no anchor. Request `/profile?link=https://example.com/ada` and assert 200 and `href="https://example.com/ada"` in the body.
