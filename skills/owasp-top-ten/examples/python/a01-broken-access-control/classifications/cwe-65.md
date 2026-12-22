# A01:2025 Broken Access Control: CWE-65 Windows Hard Link

Reference: [CWE-65](../../../../references/a01-broken-access-control/classifications/cwe-65.md)

## Vulnerable

```python
def write_audit_log(name: str, data: bytes) -> None:
    path = LOG_DIR / name
    with open(path, "ab") as handle:
        handle.write(data)
```

The log writer runs as a privileged service account, so a hard link created by a standard user in the writable logs folder, for example `audit.log` linked to `C:\Windows\System32\drivers\etc\hosts`, makes the append land on the protected target while the path still looks correct.

## Fixed

```python
def write_audit_log(name: str, data: bytes) -> None:
    if not name or name != os.path.basename(name):
        raise ValueError(f"invalid log name {name!r}")

    path = LOG_DIR / name
    if os.path.islink(path):
        raise PermissionError(f"refusing linked audit log {name!r}")

    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise PermissionError(f"refusing linked audit log {name!r}")
        os.write(fd, data)
    finally:
        os.close(fd)
```

## Why it is fixed

`os.fstat` reports the state of the file the descriptor points at, so a hard link is visible as `st_nlink` of 2 or more and is refused before any byte is written. `os.path.islink` rejects a reparse point such as a junction or a symlink at the same place, and the append uses the descriptor that was checked, so the name cannot be swapped in between. The logs folder is created with an ACL that only the service account can write, which removes the ability to create links there.

## Test idea

As a standard user run `mklink /H C:\ProgramData\Ledger\logs\audit.log C:\Windows\System32\drivers\etc\hosts`, then call `write_audit_log("audit.log", b"x")`. Expect `PermissionError`, one warning log with the refused path, and an unchanged hosts file. Call it with `audit-2026-01.log` and expect the bytes appended.
