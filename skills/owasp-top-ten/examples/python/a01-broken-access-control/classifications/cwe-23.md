# A01:2025 Broken Access Control: CWE-23 Relative Path Traversal

Reference: [CWE-23](../../../../references/a01-broken-access-control/classifications/cwe-23.md)

## Vulnerable

```python
@app.get("/reports/download")
def download_report():
    name = request.args.get("file", "").lstrip("/")
    return send_file(os.path.join("reports", name))
```

`lstrip("/")` blocks an absolute value, but `file=2025/../../.env` is a relative path whose `..` segments climb out of `reports`.

## Fixed

```python
@app.get("/reports/download")
def download_report():
    root = Path("reports").resolve()
    name = request.args.get("file", "")
    candidate_path = PurePosixPath(name)
    if (
        not name
        or candidate_path.is_absolute()
        or any(part in ("", ".", "..") for part in candidate_path.parts)
    ):
        abort(404)

    candidate = root.joinpath(*candidate_path.parts)
    if candidate.is_symlink():
        abort(404)

    path = candidate.resolve()
    if not path.is_file() or root != path and root not in path.parents:
        abort(404)

    return send_file(path)
```

## Why it is fixed

The request value is parsed as a path and rejected when any segment is `.` or `..` or when the value is absolute, so traversal input cannot survive into the join. The candidate is resolved under the fixed root, the resolved path must sit under that root, and a symlink is refused before resolution. Nested report names still work because the segment list is joined under the root.

## Test idea

Use the Flask test client with `?file=2025/../../.env`, `?file=../pyproject.toml`, and `?file=2025/q4.pdf`. Expect 404 for the first two and 200 with the PDF for the valid nested name.
