# A05:2025 Injection: CWE-89 Improper Neutralization of Special Elements used in an SQL Command

Reference: [CWE-89](../../../../references/a05-injection/classifications/cwe-89.md)

## Vulnerable

```go
func Search(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	sort := r.URL.Query().Get("sort")

	query := "SELECT id, name, price FROM products WHERE name = '" + q +
		"' ORDER BY " + sort

	rows, err := db.QueryContext(r.Context(), query)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer rows.Close()
}
```

## Fixed

```go
var productSort = map[string]string{
	"name":  "name",
	"price": "price",
}

func Search(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	column, ok := productSort[r.URL.Query().Get("sort")]
	if !ok {
		http.Error(w, "invalid sort", http.StatusBadRequest)
		return
	}

	query := "SELECT id, name, price FROM products WHERE name = $1 ORDER BY " + column
	rows, err := db.QueryContext(r.Context(), query, q)
	if err != nil {
		slog.ErrorContext(r.Context(), "product search failed", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	defer rows.Close()
}
```

## Why it is fixed

`q` is a bound argument, so the driver sends the value separately from the statement text and a quote or comment in it stays data. The `ORDER BY` column cannot be bound, so the request supplies a map key and the query text only ever accepts `name` or `price`; an unknown key returns 400 before the query runs. The vulnerable version concatenates both values, so `' OR '1'='1` rewrites the predicate and a crafted sort value rewrites the clause order. Database errors are logged with detail and returned as a generic message.

## Test idea

Send `q = ' OR '1'='1` and assert zero rows come back and no database error text is in the response. Send `sort = name; DROP TABLE products` and assert 400 and that `products` still exists. Send `sort = name` with `q = widget` and assert only widget rows come back, sorted by name.
