# A06 Go Example: Insecure Design

## Vulnerable

```go
type refundRequest struct {
	OrderID int64 `json:"order_id"`
	Amount  int64 `json:"amount_cents"`
}

func (h *Handler) Refund(w http.ResponseWriter, r *http.Request) {
	var req refundRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	// trusts the client and has no limit, idempotency, or state check
	if err := h.Payments.Refund(r.Context(), req.OrderID, req.Amount); err != nil {
		http.Error(w, "refund failed", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusOK)
}
```

A caller can refund any amount repeatedly for an order they may not own.

## Fixed

```go
type refundRequest struct {
	OrderID int64  `json:"order_id"`
	Reason  string `json:"reason"`
}

func (h *Handler) Refund(w http.ResponseWriter, r *http.Request) {
	userID, ok := auth.UserIDFromContext(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	key := r.Header.Get("Idempotency-Key")
	if key == "" {
		http.Error(w, "idempotency key required", http.StatusBadRequest)
		return
	}
	if !h.RefundLimiter.Allow(userID) {
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}

	var req refundRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}

	order, err := h.Orders.GetForUser(r.Context(), req.OrderID, userID)
	if err != nil || order.Status != "delivered" {
		http.Error(w, "refund not available", http.StatusConflict)
		return
	}
	if err := h.Payments.RefundOnce(r.Context(), order.ID, order.TotalCents, key); err != nil {
		slog.ErrorContext(r.Context(), "refund failed", "order_id", order.ID, "error", err)
		http.Error(w, "refund failed", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
```

## Why it is fixed

The refund amount comes from the stored order, not the request, so the client chooses only the target order. The design requires ownership, a valid order state, a per-user rate limit, and an idempotency key so retries cannot pay twice. A missing state or unknown precondition returns a conflict instead of continuing.

## Test idea

Post a refund with a larger `amount_cents` and assert the stored amount is used. Post the same `Idempotency-Key` twice and assert one refund. Post for an order owned by another user and assert 404 or 409 with no payment call. Exceed the limiter and assert 429.

## Depth case: State transition allowlist

### Vulnerable

```go
type updateOrderRequest struct {
	OrderID int64  `json:"order_id"`
	Status  string `json:"status"`
}

func (h *Handler) UpdateOrder(w http.ResponseWriter, r *http.Request) {
	var req updateOrderRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if err := h.Orders.SetStatus(r.Context(), req.OrderID, req.Status); err != nil {
		http.Error(w, "update failed", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
```

A caller can move an order to any status named in the request, including one that skips steps or reopens a finished order.

### Fixed

```go
type orderActionRequest struct {
	OrderID int64  `json:"order_id"`
	Action  string `json:"action"`
}

var orderTransitions = map[string]map[string]string{
	"pending": {"ship": "shipped", "cancel": "cancelled"},
	"shipped": {"deliver": "delivered"},
}

func (h *Handler) UpdateOrder(w http.ResponseWriter, r *http.Request) {
	userID, ok := auth.UserIDFromContext(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var req orderActionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	order, err := h.Orders.GetForUser(r.Context(), req.OrderID, userID)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	next, ok := orderTransitions[order.Status][req.Action]
	if !ok {
		http.Error(w, "invalid state transition", http.StatusConflict)
		return
	}
	if err := h.Orders.Transition(r.Context(), order.ID, order.Status, next); err != nil {
		http.Error(w, "state change failed", http.StatusConflict)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
```

### Why it is fixed

The request names an action, not an arbitrary target status. The allowed next status comes from a fixed transition table keyed by the current status and action, and the update must match the current status atomically. Ownership is checked before the transition, and unknown transitions return a conflict.

### Test idea

Send `status=delivered` for a pending order and expect 409 with no state change. Send `action=cancel` for a pending order and expect 204 with status `cancelled`. Send `action=ship` for an already shipped order and expect 409.
