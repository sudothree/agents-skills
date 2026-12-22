# A01:2025 Broken Access Control: CWE-22 Improper Limitation of a Pathname to a Restricted Directory

Reference: [CWE-22](../../../../references/a01-broken-access-control/classifications/cwe-22.md)

## Vulnerable

```python
@app.get("/invoices/download")
def download_invoice():
    name = request.args.get("file", "")
    return send_file(os.path.join("invoices", name))
```

A request with `file=../../etc/passwd` makes `send_file` read outside the `invoices` directory.

## Fixed

```python
@app.get("/invoices/download")
def download_invoice():
    root = Path("invoices").resolve()
    name = secure_filename(request.args.get("file", ""))
    if not name:
        abort(404)

    candidate = root / name
    if candidate.is_symlink():
        abort(404)

    path = candidate.resolve()
    if root not in path.parents or not path.is_file():
        abort(404)

    return send_file(path)
```

## Why it is fixed

`secure_filename` strips directory separators, so the value can no longer contain `..` or a path. The candidate is rejected when it is a symlink, and the resolved path is checked to sit under the resolved root. All failures return the same 404.

## Test idea

Use the Flask test client with `?file=../../etc/passwd`, `?file=/etc/passwd`, and a valid invoice name. Expect 404 for the first two and 200 only for the valid name. Place a symlink in `invoices` that points outside the root and expect 404.
