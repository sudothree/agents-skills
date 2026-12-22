# A01 Go Example: Broken Access Control

## Vulnerable

```go
func (h *Handler) GetOrder(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	var o Order
	err := h.DB.QueryRowContext(r.Context(),
		`SELECT id, user_id, total_cents FROM orders WHERE id = $1`, id,
	).Scan(&o.ID, &o.UserID, &o.TotalCents)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	_ = json.NewEncoder(w).Encode(o)
}
```

Any authenticated caller can read any order by changing `id`.

## Fixed

```go
func (h *Handler) GetOrder(w http.ResponseWriter, r *http.Request) {
	userID, ok := auth.UserIDFromContext(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}

	var o Order
	err = h.DB.QueryRowContext(r.Context(),
		`SELECT id, user_id, total_cents FROM orders WHERE id = $1 AND user_id = $2`,
		id, userID,
	).Scan(&o.ID, &o.UserID, &o.TotalCents)
	if errors.Is(err, sql.ErrNoRows) {
		slog.WarnContext(r.Context(), "order access denied or missing",
			"order_id", id, "user_id", userID)
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if err != nil {
		slog.ErrorContext(r.Context(), "order load failed", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(o)
}
```

## Why it is fixed

The caller comes from verified session state, not the request body. The query itself carries the ownership predicate, so the row never leaves the database for another user. A missing row and a row owned by someone else produce the same 404, and the denial is logged for alerting.

## Test idea

Call the handler as user A with an order owned by user B. Expect 404, no order body, and one warning log with `order_id` and `user_id`. Call it as user B and expect 200.

## Depth case: Request-derived file paths

### Vulnerable

```go
func (h *Handler) DownloadInvoice(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("file")
	http.ServeFile(w, r, filepath.Join("invoices", name))
}
```

A request with `file=../../etc/passwd` resolves outside the `invoices` directory.

### Fixed

```go
func (h *Handler) DownloadInvoice(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("file")
	if name == "" || filepath.IsAbs(name) || filepath.Base(name) != name {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}

	root := "invoices"
	path := filepath.Join(root, name)
	if !strings.HasPrefix(path, root+string(os.PathSeparator)) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink != 0 {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}

	http.ServeFile(w, r, path)
}
```

### Why it is fixed

The request value must be a single base name with no directory component. The path is joined under a fixed root and checked to stay inside that root before the file is served. Symlinks are rejected, so a link inside the directory cannot redirect the read to another file. Traversal attempts return the same generic 404 as a missing file.

### Test idea

Request `file=../../etc/passwd`, `file=/etc/passwd`, and a valid invoice filename. Expect 404 with no file body for the first two, and 200 only for the valid file. Place a symlink inside `invoices` that points outside the root and expect 404 as well.
