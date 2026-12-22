# A05:2025 Injection: CWE-90 Improper Neutralization of Special Elements used in an LDAP Query

Reference: [CWE-90](../../../../references/a05-injection/classifications/cwe-90.md)

## Vulnerable

```python
@app.get("/directory")
def directory():
    name = request.args.get("name", "")

    found = conn.search(
        "ou=users,dc=example,dc=com",
        f"(uid={name})",
        attributes=["mail"],
    )

    return jsonify(found=found, entries=[str(entry.entry_dn) for entry in conn.entries])
```

## Fixed

```python
from ldap3.utils.conv import escape_filter_chars

USER_BASE_DN = "ou=users,dc=example,dc=com"

@app.get("/directory")
def directory():
    name = request.args.get("name", "")
    if not name or len(name) > 64:
        return jsonify(error="invalid uid"), 400

    found = conn.search(
        USER_BASE_DN,
        f"(uid={escape_filter_chars(name)})",
        attributes=["mail"],
        size_limit=10,
    )

    return jsonify(
        found=found,
        entries=[str(entry.entry_dn) for entry in conn.entries],
    )
```

## Why it is fixed

`escape_filter_chars` escapes `*`, `(`, `)`, `\`, and NUL in `name`, so the value cannot terminate the `uid=` assertion or add another one. The base DN is a module constant, so no request value can redirect the search to a different subtree. `size_limit=10` caps the result, and empty or oversized input is rejected before the directory is queried. The vulnerable version interpolates the raw value, so `*)(uid=*` turns an exact match into a wildcard search that returns every entry.

## Test idea

Send `name = *)(uid=*)` and assert `entries` is empty and the served filter contains `\2a` and `\28`. Send `name = ` (empty) and assert 400 with no search issued. Send `name = ada` and assert exactly one distinguished name returns with a `mail` attribute.
