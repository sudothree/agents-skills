# A09 Python Example: Security Logging and Alerting Failures

## Vulnerable

```python
@app.post("/login")
def login():
    username = request.form["username"]
    password = request.form["password"]

    ok = auth.check(username, password)
    if not ok:
        print(f"login failed for {username} password={password}", file=sys.stderr)
        return jsonify(error="invalid credentials"), 401
    return "", 200
```

## Fixed

```python
@app.post("/login")
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    request_id = g.request_id

    ok, err = auth.check(username, password)
    if err is not None or not ok:
        reason = "check_error" if err is not None else "bad_password"
        logger.warning(
            "auth.login.failed",
            reason=reason,
            user_ref=opaque_user_ref(username),
            client_ip=request.remote_addr,
            request_id=request_id,
        )
        alerts.on_login_failure(opaque_user_ref(username), request.remote_addr)
        return jsonify(error=f"invalid credentials ({request_id})"), 401

    logger.info(
        "auth.login.succeeded",
        user_ref=opaque_user_ref(username),
        client_ip=request.remote_addr,
        request_id=request_id,
    )
    return "", 200
```

## Why it is fixed

Every outcome emits one structured event through `structlog` with a fixed event name and reason, so alert rules can match a field instead of parsing prose. Passwords, tokens, and raw emails never enter a log; the user is represented by a stable opaque reference. The JSON renderer quotes and escapes values, and fixed keys keep user input out of field names. The `request_id` links the client error to the log and the alert hook receives the same failure.

## Test idea

Capture logs with `structlog.testing.capture_logs`, submit a failed login with a password and a username containing a newline and `password=forged`, and assert one event is emitted, `password` is absent, the username is encoded, and the event and reason fields are fixed. Submit a repeated failure and assert the alert hook fires after the configured count.
