# A01:2025 Broken Access Control: CWE-61 UNIX Symbolic Link (Symlink) Following

Reference: [CWE-61](../../../../references/a01-broken-access-control/classifications/cwe-61.md)

## Vulnerable

```python
def save_thumbnail(name: str, data: bytes) -> None:
    path = THUMB_DIR / name
    with open(path, "wb") as handle:
        handle.write(data)
```

The thumbnail worker runs with more privileges than the account that can write the upload directory, and `open(path, "wb")` follows a symlink, so `session-42.png -> /etc/cron.d/nightly` turns the write into a write to the target.

## Fixed

```python
def save_thumbnail(name: str, data: bytes) -> None:
    if not name or name != os.path.basename(name):
        raise ValueError(f"invalid thumbnail name {name!r}")

    path = THUMB_DIR / name
    fd = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o640,
    )
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise PermissionError(f"thumbnail {name!r} is not a regular file")
        os.write(fd, data)
    finally:
        os.close(fd)
```

## Why it is fixed

`O_NOFOLLOW` fails the open when the last component is a symlink and `O_EXCL` fails when the path already exists, so a link created by the lower-privileged account is never traversed or reused. The `os.fstat` check runs on the descriptor and refuses anything that is not a single-link regular file, and the bytes go to that descriptor. Keeping each account's uploads in its own directory removes the shared writable location the attack needs.

## Test idea

Create a symlink `thumbs/session-42.png` that points at `/etc/cron.d/nightly`, then call `save_thumbnail("session-42.png", b"x")`. Expect `PermissionError` or `FileExistsError`, a log entry naming the refused path, no change to `/etc/cron.d/nightly`, and a new regular file for `session-43.png`.
