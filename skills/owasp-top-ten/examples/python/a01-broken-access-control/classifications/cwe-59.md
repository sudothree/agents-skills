# A01:2025 Broken Access Control: CWE-59 Improper Link Resolution Before File Access ('Link Following')

Reference: [CWE-59](../../../../references/a01-broken-access-control/classifications/cwe-59.md)

## Vulnerable

```python
@app.get("/exports/<name>")
def read_export(name: str):
    path = os.path.join("exports", name)
    if not os.path.isfile(path):  # follows a link to its target
        abort(404)
    return send_file(path)  # resolves the link again
```

The check and the read are separate resolutions of the same name, so a link in `exports` decides which file is served.

## Fixed

```python
@app.get("/exports/<name>")
def read_export(name: str):
    root = Path("exports").resolve()
    if not name or name != os.path.basename(name):
        abort(404)

    fd = os.open(root / name, os.O_RDONLY | os.O_NOFOLLOW)
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        os.close(fd)
        abort(404)

    with os.fdopen(fd, "rb") as handle:
        return send_file(handle, mimetype="text/csv", download_name=name)
```

## Why it is fixed

`O_NOFOLLOW` fails the open when the final component is a symlink, so the link is never followed. All checks run on the opened descriptor with `os.fstat`, which cannot be redirected between the check and the read, and a non-regular file or a file with extra links is refused. The response streams from the descriptor that was checked.

## Test idea

Create a symlink `exports/latest.csv` that points at `/etc/passwd` and request `/exports/latest.csv`. Expect 404 with no body. Request the regular file `/exports/export-2026-01.csv` and expect 200 with the CSV.
