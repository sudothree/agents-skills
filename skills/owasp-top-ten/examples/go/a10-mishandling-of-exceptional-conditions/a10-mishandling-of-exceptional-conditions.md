# A10 Go Example: Mishandling of Exceptional Conditions

## Vulnerable

```go
func (h *Handler) PayInvoice(w http.ResponseWriter, r *http.Request) {
	amount, _ := strconv.ParseInt(r.URL.Query().Get("amount"), 10, 64)

	mode := r.URL.Query().Get("mode")
	allowed := true
	switch mode {
	case "standard":
		allowed = true
	default:
		allowed = true // unknown mode fails open
	}
	if !allowed {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	tx, err := h.DB.BeginTx(r.Context(), nil)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if _, err := tx.ExecContext(r.Context(),
		`UPDATE invoices SET paid = true, amount = $1 WHERE id = $2`,
		amount, r.PathValue("id")); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return // tx is left open and nothing is rolled back
	}
	_ = tx.Commit()
	w.WriteHeader(http.StatusNoContent)
}
```

## Fixed

```go
var (
	errBadInput = errors.New("bad input")
	errNotFound = errors.New("not found")
)

func (h *Handler) PayInvoice(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestID(r.Context())
	raw := r.URL.Query().Get("amount")
	amount, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || amount <= 0 {
		h.writeError(w, r, reqID, errBadInput)
		return
	}

	mode := r.URL.Query().Get("mode")
	switch mode {
	case "standard", "installment":
	default:
		h.writeError(w, r, reqID, errBadInput)
		return
	}

	tx, err := h.DB.BeginTx(r.Context(), nil)
	if err != nil {
		h.writeError(w, r, reqID, err)
		return
	}
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			slog.ErrorContext(r.Context(), "rollback failed", "request_id", reqID, "error", rbErr)
		}
	}()

	res, err := tx.ExecContext(r.Context(),
		`UPDATE invoices SET paid = true, amount = $1 WHERE id = $2`,
		amount, r.PathValue("id"))
	if err != nil {
		h.writeError(w, r, reqID, err)
		return
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		h.writeError(w, r, reqID, errNotFound)
		return
	}
	if err := tx.Commit(); err != nil {
		h.writeError(w, r, reqID, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) writeError(w http.ResponseWriter, r *http.Request, reqID string, err error) {
	status := http.StatusInternalServerError
	msg := "internal error"
	switch {
	case errors.Is(err, errBadInput):
		status, msg = http.StatusBadRequest, "invalid request"
	case errors.Is(err, errNotFound):
		status, msg = http.StatusNotFound, "not found"
	}
	slog.ErrorContext(r.Context(), "request failed",
		"request_id", reqID, "status", status, "error", err)
	http.Error(w, msg+" ("+reqID+")", status)
}
```

## Why it is fixed

Every parse and write failure is checked, and a missing amount or unknown mode rejects instead of taking a permissive default. The deferred rollback runs on every return path and its error is logged, while `sql.ErrTxDone` is ignored after a successful commit. `writeError` maps known errors to safe statuses and messages, logs the detail server-side, and adds the correlation ID. The client never sees the raw error or a partial state.

## Test idea

Call with no `amount`, with `amount=abc`, with `mode=unknown`, and with a valid amount. Expect 400 for the first three with a correlation ID and a logged error, and no database change. Force a failure after the update and assert the invoice stays unpaid and the rollback error path is covered.

## Depth case: Nil lookup result and unchecked type assertion

### Vulnerable

```go
func (r *InvoiceRepo) FindInvoice(ctx context.Context, id string) (*Invoice, error) {
	var inv Invoice
	err := r.DB.QueryRowContext(ctx,
		`SELECT id, amount_cents FROM invoices WHERE id = $1`, id).
		Scan(&inv.ID, &inv.AmountCents)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &inv, err
}

func (h *Handler) RefundInvoice(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	inv, err := h.Invoices.FindInvoice(r.Context(), r.PathValue("id"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	amount := payload["amount"].(float64)
	_ = h.Invoices.Refund(r.Context(), inv.ID, int64(amount))
	w.WriteHeader(http.StatusNoContent)
}
```

A missing invoice returns `nil, nil`, so the handler reads `inv.ID` on a nil pointer and panics. A JSON `amount` of the wrong type makes the type assertion panic.

### Fixed

```go
func (r *InvoiceRepo) FindInvoice(ctx context.Context, id string) (*Invoice, error) {
	var inv Invoice
	err := r.DB.QueryRowContext(ctx,
		`SELECT id, amount_cents FROM invoices WHERE id = $1`, id).
		Scan(&inv.ID, &inv.AmountCents)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errNotFound
	}
	if err != nil {
		return nil, err
	}
	return &inv, nil
}

func (h *Handler) RefundInvoice(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestID(r.Context())
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil {
		h.writeError(w, r, reqID, errBadInput)
		return
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		h.writeError(w, r, reqID, errBadInput)
		return
	}
	amount, ok := payload["amount"].(float64)
	if !ok || amount <= 0 {
		h.writeError(w, r, reqID, errBadInput)
		return
	}
	inv, err := h.Invoices.FindInvoice(r.Context(), r.PathValue("id"))
	if err != nil {
		h.writeError(w, r, reqID, err)
		return
	}
	if inv == nil {
		h.writeError(w, r, reqID, errNotFound)
		return
	}
	if err := h.Invoices.Refund(r.Context(), inv.ID, int64(amount)); err != nil {
		h.writeError(w, r, reqID, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
```

### Why it is fixed

`FindInvoice` returns `errNotFound` instead of `nil, nil`, and the handler still checks `inv == nil` before reading fields. The type assertion uses comma-ok and rejects a missing or wrong-typed amount with 400. The body is bounded, and every error goes through `writeError`, so the client sees a generic response with a correlation ID.

### Test idea

Call with an order ID that has no row. Expect 404 with no panic. Send a body where `amount` is a string or missing. Expect 400 and no refund call. Send a valid amount and existing order. Expect 204.
