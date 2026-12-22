# A09 Go Example: Security Logging and Alerting Failures

## Vulnerable

```go
func (h *Handler) Login(w http.ResponseWriter, r *http.Request) {
	username := r.FormValue("username")
	password := r.FormValue("password")

	ok, err := h.Auth.Check(r.Context(), username, password)
	if err != nil || !ok {
		fmt.Printf("login failed for %s password=%s err=%v\n", username, password, err)
		http.Error(w, "invalid credentials", http.StatusUnauthorized)
		return
	}
	w.WriteHeader(http.StatusOK)
}
```

## Fixed

```go
func (h *Handler) Login(w http.ResponseWriter, r *http.Request) {
	username := r.FormValue("username")
	password := r.FormValue("password")
	reqID := middleware.RequestID(r.Context())

	ok, err := h.Auth.Check(r.Context(), username, password)
	if err != nil || !ok {
		reason := "bad_password"
		if err != nil {
			reason = "check_error"
		}
		slog.WarnContext(r.Context(), "security.auth.login.failed",
			"event", "auth.login.failed",
			"reason", reason,
			"user_hash", opaqueUserRef(username),
			"client_ip", r.RemoteAddr,
			"request_id", reqID,
		)
		h.Alerts.OnLoginFailure(r.Context(), opaqueUserRef(username), r.RemoteAddr)
		http.Error(w, "invalid credentials "+reqID, http.StatusUnauthorized)
		return
	}

	slog.InfoContext(r.Context(), "security.auth.login.succeeded",
		"event", "auth.login.succeeded",
		"user_hash", opaqueUserRef(username),
		"client_ip", r.RemoteAddr,
		"request_id", reqID,
	)
	w.WriteHeader(http.StatusOK)
}
```

## Why it is fixed

Every outcome emits one structured event with a stable `event` name and `reason`, so alert rules can match a field instead of parsing prose. Passwords, tokens, and raw emails never enter a log; the user is represented by a stable opaque reference. `slog` quotes and escapes values, and fixed keys keep user input out of field names. The `request_id` links the client error to the log and the alert hook receives the same failure.

## Test idea

Capture logs with a `slog` handler, submit a failed login with a password and a username containing a newline and `password=forged`, and assert one event is emitted, `password` is absent, the username is encoded, and the `event` and `reason` fields are fixed. Submit a repeated failure and assert the alert hook fires after the configured count.

## Depth case: Access-denied path without a security event

### Vulnerable

```go
func (h *Handler) DeleteOrder(w http.ResponseWriter, r *http.Request) {
	userID, _ := auth.UserIDFromContext(r.Context())
	order, err := h.Orders.Get(r.Context(), r.PathValue("id"))
	if err != nil || order.UserID != userID {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err := h.Orders.Delete(r.Context(), order.ID); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
```

A denied delete returns early without a log record or alert, and the response distinguishes forbidden from missing.

### Fixed

```go
func (h *Handler) DeleteOrder(w http.ResponseWriter, r *http.Request) {
	userID, ok := auth.UserIDFromContext(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	orderID := r.PathValue("id")
	order, err := h.Orders.Get(r.Context(), orderID)
	if err != nil || order.UserID != userID {
		reqID := middleware.RequestID(r.Context())
		slog.WarnContext(r.Context(), "security.authz.order.delete.denied",
			"event", "authz.denied",
			"action", "order.delete",
			"order_id", orderID,
			"user_id", userID,
			"request_id", reqID,
		)
		h.Alerts.OnAccessDenied(r.Context(), userID, "order.delete")
		http.Error(w, "not found "+reqID, http.StatusNotFound)
		return
	}
	if err := h.Orders.Delete(r.Context(), order.ID); err != nil {
		slog.ErrorContext(r.Context(), "order delete failed", "order_id", order.ID, "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
```

### Why it is fixed

A missing or foreign order takes one path: one structured `authz.denied` event with fixed fields, one alert hook call, and the same generic 404 carrying a correlation ID. The event names the action and actor so an alert rule can match it. The response no longer reveals whether the order exists.

### Test idea

Call the handler as user A for an order owned by user B. Expect 404 with no order details, one `authz.denied` event containing `event`, `action`, `order_id`, `user_id`, and `request_id`, and one alert hook call. Call it as the owner and expect 204.
