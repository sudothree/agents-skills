# A07 Go Example: Authentication Failures

## Vulnerable

```go
func (h *Handler) Login(w http.ResponseWriter, r *http.Request) {
	username := r.FormValue("username")
	password := r.FormValue("password")

	user, err := h.Users.FindByUsername(r.Context(), username)
	if err != nil {
		http.Error(w, "user not found", http.StatusUnauthorized)
		return
	}
	if user.PasswordHash != sha256Hex(password) {
		http.Error(w, "wrong password", http.StatusUnauthorized)
		return
	}
	http.Redirect(w, r, "/home?session="+user.ID, http.StatusFound)
}
```

## Fixed

```go
func (h *Handler) Login(w http.ResponseWriter, r *http.Request) {
	username := r.FormValue("username")
	password := r.FormValue("password")

	if !h.LoginLimiter.Allow(username + "|" + r.RemoteAddr) {
		http.Error(w, "try again later", http.StatusTooManyRequests)
		return
	}

	user, err := h.Users.FindByUsername(r.Context(), username)
	if err != nil {
		h.verifyDummy(password)
		slog.WarnContext(r.Context(), "login failed", "reason", "unknown_user")
		http.Error(w, "invalid credentials", http.StatusUnauthorized)
		return
	}
	if !argon2Verify(password, user.PasswordHash) {
		slog.WarnContext(r.Context(), "login failed", "reason", "bad_password", "user_id", user.ID)
		http.Error(w, "invalid credentials", http.StatusUnauthorized)
		return
	}

	sessionID, err := h.Sessions.Create(r.Context(), user.ID)
	if err != nil {
		slog.ErrorContext(r.Context(), "session create failed", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "session",
		Value:    sessionID,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   3600,
	})
	http.Redirect(w, r, "/home", http.StatusSeeOther)
}
```

## Why it is fixed

Unknown users and wrong passwords return the same status and body, and the unknown path still verifies a dummy hash to avoid a timing shortcut. Password verification uses the adaptive hash format. A per-user and per-source limiter slows stuffing without locking the account. Session IDs come from the server, rotate on login, stay in an `HttpOnly` `Secure` cookie, and never appear in a URL. Security events carry a fixed event name and reason.

## Test idea

Log in with an unknown user and with a known user and a wrong password. Assert identical status, body, and similar timing. Hit the limiter and assert 429. Log in successfully and assert the cookie is `HttpOnly` and `Secure`, the old session ID does not remain valid, and logout invalidates it.

## Depth case: JWT algorithm and claim validation

### Vulnerable

```go
func (h *Handler) VerifyToken(raw string) error {
	token, err := jwt.Parse(raw, func(t *jwt.Token) (any, error) {
		return h.PublicKey, nil
	})
	if err != nil || !token.Valid {
		return errInvalidToken
	}
	return nil
}
```

The key function accepts any signing method and the parser does not require the expected audience, issuer, or expiry.

### Fixed

```go
func (h *Handler) VerifyToken(raw string) error {
	token, err := jwt.Parse(raw, func(t *jwt.Token) (any, error) {
		if t.Method.Alg() != jwt.SigningMethodRS256.Alg() {
			return nil, errInvalidToken
		}
		return h.PublicKey, nil
	},
		jwt.WithValidMethods([]string{jwt.SigningMethodRS256.Alg()}),
		jwt.WithAudience(h.Audience),
		jwt.WithIssuer(h.Issuer),
		jwt.WithExpirationRequired(),
	)
	if err != nil || !token.Valid {
		return errInvalidToken
	}
	return nil
}
```

### Why it is fixed

The parser restricts verification to RS256 and rejects any other algorithm, including `none` and symmetric alternatives. The audience and issuer are checked against the service configuration, and a token without an expiry is rejected. A token minted for another service or issuer no longer authenticates to this handler.

### Test idea

Sign a token with `HS256` or `alg: none` and expect rejection. Send a valid RS256 token with the wrong `aud`, the wrong `iss`, or no `exp` claim and expect rejection. Send a token with all claims valid and expect success.
