# A08 Go Example: Software or Data Integrity Failures

## Vulnerable

```go
type event struct {
	ID      string `json:"id"`
	UserID  string `json:"user_id"`
	Amount  int64  `json:"amount_cents"`
	Payload any    `json:"payload"`
}

func Webhook(w http.ResponseWriter, r *http.Request) {
	var ev event
	if err := json.NewDecoder(r.Body).Decode(&ev); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	_ = processEvent(ev)
	w.WriteHeader(http.StatusOK)
}
```

Any caller can post an arbitrary event, and an old captured request can be replayed.

## Fixed

```go
type webhookEvent struct {
	ID     string `json:"id"`
	UserID string `json:"user_id"`
	Amount int64  `json:"amount_cents"`
}

func Webhook(secret []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
		if err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		ts, err := strconv.ParseInt(r.Header.Get("X-Timestamp"), 10, 64)
		if err != nil || time.Since(time.Unix(ts, 0)).Abs() > 5*time.Minute {
			http.Error(w, "stale request", http.StatusUnauthorized)
			return
		}
		sig, err := hex.DecodeString(r.Header.Get("X-Signature"))
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		mac := hmac.New(sha256.New, secret)
		mac.Write([]byte(r.Header.Get("X-Timestamp")))
		mac.Write([]byte("."))
		mac.Write(body)
		if !hmac.Equal(sig, mac.Sum(nil)) {
			slog.WarnContext(r.Context(), "webhook signature rejected")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		var ev webhookEvent
		if err := json.Unmarshal(body, &ev); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if err := processEvent(r.Context(), ev); err != nil {
			slog.ErrorContext(r.Context(), "event failed", "error", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}
}
```

## Why it is fixed

The signature is checked over the exact body bytes before any parsing, so re-marshaling cannot change the signed content. The comparison uses `hmac.Equal`, and the timestamp bounds replay to a five-minute window. The body is size-limited and decoded into a narrow type with no `any` fields. Failures are logged without leaking the signature or secret.

## Test idea

Send a valid signed body and expect 202. Change one byte of the body and expect 401. Send a valid body signed with an old timestamp and expect 401. Send a body larger than the limit and expect 400 or 413.

## Depth case: Generic decoding and type switch default

### Vulnerable

```go
func (h *Handler) ApplyEvent(w http.ResponseWriter, r *http.Request) {
	var payload any
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	switch v := payload.(type) {
	case map[string]any:
		id, _ := v["id"].(string)
		if err := h.Store.Apply(r.Context(), id); err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
	}
	w.WriteHeader(http.StatusOK)
}
```

The handler decodes arbitrary JSON, ignores the type assertion result, and has no default branch. Unknown input shapes still receive 200.

### Fixed

```go
type typedEvent struct {
	ID   string `json:"id"`
	Type string `json:"type"`
}

func (h *Handler) ApplyEvent(w http.ResponseWriter, r *http.Request) {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	var ev typedEvent
	if err := dec.Decode(&ev); err != nil || ev.ID == "" {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	switch ev.Type {
	case "created":
		if err := h.Store.Apply(r.Context(), ev.ID); err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
	default:
		http.Error(w, "unsupported event", http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
```

### Why it is fixed

The request is decoded into a narrow struct with known fields and a size bound. Unknown fields and unknown event types are rejected by the default branch before the store action runs. A missing ID is rejected instead of passing an empty value into the store.

### Test idea

Send a JSON array, an unknown `type`, an extra field, and an empty `id`. Expect 400 for each and assert `Store.Apply` is not called. Send a valid `created` event and expect 204.
