# A05:2025 Injection: CWE-90 Improper Neutralization of Special Elements used in an LDAP Query

Reference: [CWE-90](../../../../references/a05-injection/classifications/cwe-90.md)

## Vulnerable

```go
func FindUser(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")

	entries, err := h.LDAP.Search(r.Context(), "ou=users,dc=example,dc=com",
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		"(uid="+name+")", nil)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	defer entries.Close()
}
```

## Fixed

```go
const userBaseDN = "ou=users,dc=example,dc=com"

func (h *Handler) FindUser(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	if name == "" || len(name) > 64 {
		http.Error(w, "invalid uid", http.StatusBadRequest)
		return
	}

	filter := "(uid=" + ldap.EscapeFilter(name) + ")"
	entries, err := h.LDAP.Search(r.Context(), userBaseDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 10, 5, false,
		filter, []string{"mail"})
	if err != nil {
		slog.ErrorContext(r.Context(), "ldap search failed", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	defer entries.Close()
}
```

## Why it is fixed

`ldap.EscapeFilter` escapes the filter metacharacters `*`, `(`, `)`, `\`, and NUL in `name`, so the value cannot close the `uid=` clause or add a second clause. The base DN is a constant, so no request value can move the search to another subtree. The size and time limits bound the result to one small lookup, and empty or oversized input is rejected before the directory is contacted. The vulnerable version concatenates the raw value, so `*)(uid=*` turns an exact match into a wildcard search.

## Test idea

Send `name = *)(uid=*)` and assert zero entries come back and that the logged filter shows escaped `\2a`, `\28`, and `\29` characters. Send `name = ` (empty) and assert 400 with no search call. Send a real uid and assert exactly one entry with a `mail` attribute.
