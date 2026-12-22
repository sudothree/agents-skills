# A05 Go Example: Injection

## Vulnerable

```go
func Search(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	rows, err := db.Query("SELECT id, name FROM products WHERE name = '" + q + "'")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	cmd := exec.Command("sh", "-c", "report --filter "+q)
	_ = cmd

	tmpl := texttemplate.Must(texttemplate.New("row").Parse("<li>{{.}}</li>"))
	_ = tmpl.Execute(w, q)
	_ = rows
}
```

## Fixed

```go
type productRow struct {
	ID   int64
	Name string
}

func Search(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")

	rows, err := db.QueryContext(r.Context(),
		`SELECT id, name FROM products WHERE name = $1`, q)
	if err != nil {
		slog.ErrorContext(r.Context(), "product search failed", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var items []productRow
	for rows.Next() {
		var p productRow
		if err := rows.Scan(&p.ID, &p.Name); err != nil {
			slog.ErrorContext(r.Context(), "row scan failed", "error", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		items = append(items, p)
	}

	cmd := exec.CommandContext(r.Context(), "report", "--filter", q)
	_ = cmd

	tmpl := htmltemplate.Must(htmltemplate.New("list").Parse(`<ul>{{range .}}<li>{{.Name}}</li>{{end}}</ul>`))
	_ = tmpl.Execute(w, items)
}
```

## Why it is fixed

The query binds `q` as a parameter, so the database treats it as data even when it contains quotes or SQL comments. The subprocess receives `q` as one argument with no shell, so metacharacters have no interpreter. `html/template` escapes the product name for the HTML context. Errors are logged with detail and returned as a generic message.

## Test idea

Send `q = ' OR 1=1 --` and assert no product rows come back and no database error is exposed. Send `q = "; touch /tmp/pwned"` and assert the command receives it as a literal argument. Send `q = <script>alert(1)</script>` and assert the rendered HTML contains an escaped entity.

## Depth case: LDAP filter construction

### Vulnerable

```go
func (h *Handler) FindUser(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	entries, err := h.LDAP.Search(r.Context(), "ou=users,dc=example,dc=com",
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		"(uid="+name+")", nil)
	if err != nil {
		slog.ErrorContext(r.Context(), "ldap search failed", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	defer entries.Close()
}
```

### Fixed

```go
func (h *Handler) FindUser(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	if name == "" {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	filter := "(uid=" + ldap.EscapeFilter(name) + ")"
	entries, err := h.LDAP.Search(r.Context(), "ou=users,dc=example,dc=com",
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		filter, nil)
	if err != nil {
		slog.ErrorContext(r.Context(), "ldap search failed", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	defer entries.Close()
}
```

### Why it is fixed

The base DN is fixed and the user value passes through `ldap.EscapeFilter`, so filter metacharacters are escaped before the filter string is built. The input can no longer close the `uid=` clause or add another filter. Empty input is rejected before the directory search.

### Test idea

Send `name=*)(uid=*)` and a normal username. Expect the escaped filter to match only an exact uid and no wildcard result. Assert the constructed filter contains escaped parentheses and asterisk, and empty input receives 400.
