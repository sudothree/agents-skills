# A07 Python Example: Authentication Failures

## Vulnerable

```python
@app.post("/login")
def login():
    username = request.form["username"]
    password = request.form["password"]

    user = users.find_by_username(username)
    if user is None:
        return jsonify(error="user not found"), 401
    if user.password_hash != hashlib.sha256(password.encode()).hexdigest():
        return jsonify(error="wrong password"), 401
    return redirect(f"/home?session={user.id}")
```

## Fixed

```python
@app.post("/login")
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")

    if not login_limiter.allow(f"{username}|{request.remote_addr}"):
        return jsonify(error="try again later"), 429

    user = users.find_by_username(username)
    if user is None:
        verify_dummy_password(password)
        app.logger.warning(
            "login failed",
            extra={"event": "auth.login.failed", "reason": "unknown_user"},
        )
        return jsonify(error="invalid credentials"), 401
    if not verify_password(password, user.password_hash):
        app.logger.warning(
            "login failed",
            extra={
                "event": "auth.login.failed",
                "reason": "bad_password",
                "user_id": user.id,
            },
        )
        return jsonify(error="invalid credentials"), 401

    session_id = sessions.create(user.id)
    response = redirect("/home", code=303)
    response.set_cookie(
        "session",
        session_id,
        path="/",
        httponly=True,
        secure=True,
        samesite="Lax",
        max_age=3600,
    )
    return response
```

## Why it is fixed

Unknown users and wrong passwords return the same status and body, and the unknown path still verifies a dummy hash to avoid a timing shortcut. Password verification uses the adaptive hash format. A per-user and per-source limiter slows stuffing without locking the account. Session IDs come from the server, rotate on login, stay in an `HttpOnly` `Secure` cookie, and never appear in a URL. Security events carry a fixed event name and reason.

## Test idea

Log in with an unknown user and with a known user and a wrong password. Assert identical status, body, and similar timing. Hit the limiter and assert 429. Log in successfully and assert the cookie is `HttpOnly` and `Secure`, the old session ID does not remain valid, and logout invalidates it.
