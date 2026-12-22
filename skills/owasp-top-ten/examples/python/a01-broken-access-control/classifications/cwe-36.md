# A01:2025 Broken Access Control: CWE-36 Absolute Path Traversal

Reference: [CWE-36](../../../../references/a01-broken-access-control/classifications/cwe-36.md)

## Vulnerable

```python
@app.get("/attachments/download")
def download_attachment():
    return send_file(request.args.get("file", ""))
```

The request value is passed to `send_file` as a path, so `?file=/etc/passwd` or `?file=C:\Windows\win.ini` reads any file the process can open.

## Fixed

```python
@app.get("/attachments/download")
def download_attachment():
    root = Path("attachments").resolve()
    name = request.args.get("file", "")
    windows_path = PureWindowsPath(name)

    if (
        not name
        or windows_path.is_absolute()
        or windows_path.drive
        or name.startswith(("/", "\\"))
    ):
        abort(404)

    candidate = root / name
    if candidate.is_symlink():
        abort(404)

    path = candidate.resolve()
    if not path.is_file() or root not in path.parents:
        abort(404)

    return send_file(path)
```

## Why it is fixed

Parsing the value as a Windows path catches both a POSIX absolute path and the Windows forms: a drive letter, a UNC share, and a device prefix. Those values never reach the join, and the resolved result must sit under the resolved `attachments` root. Missing files and rejected values return the same 404.

## Test idea

Use the Flask test client with `?file=/etc/passwd`, `?file=C:\Windows\win.ini`, `?file=\\server\share\secret.txt`, and `?file=scan-4411.pdf`. Expect 404 for the three absolute forms and 200 with the PDF for the valid name.
