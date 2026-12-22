# A09 Laravel Example: Security Logging and Alerting Failures

## Vulnerable

```php
Route::post('/login', function (Request $request) {
    $username = (string) $request->input('username', '');
    $password = (string) $request->input('password', '');

    $ok = Auth::attempt([
        'username' => $username,
        'password' => $password,
    ]);
    if (!$ok) {
        Log::info("login failed for {$username} password={$password}");
        return response()->json(['error' => 'invalid credentials'], 401);
    }

    return response('', 200);
});
```

## Fixed

```php
Route::post('/login', function (Request $request) {
    $username = (string) $request->input('username', '');
    $password = (string) $request->input('password', '');
    $requestId = (string) $request->attributes->get(
        'request_id',
        bin2hex(random_bytes(8)),
    );
    $clientIp = (string) $request->ip();

    try {
        $ok = Auth::attempt([
            'username' => $username,
            'password' => $password,
        ]);
        $error = null;
    } catch (Throwable $caught) {
        $ok = false;
        $error = $caught;
    }

    if ($error !== null || !$ok) {
        $reason = $error !== null ? 'check_error' : 'bad_password';
        $userRef = opaque_user_ref($username);
        Log::warning('security.auth.login.failed', [
            'event' => 'auth.login.failed',
            'reason' => $reason,
            'user_ref' => $userRef,
            'client_ip' => $clientIp,
            'request_id' => $requestId,
        ]);
        app(AlertService::class)->onLoginFailure($userRef, $clientIp);
        return response()->json([
            'error' => 'invalid credentials (' . $requestId . ')',
        ], 401);
    }

    Log::info('security.auth.login.succeeded', [
        'event' => 'auth.login.succeeded',
        'user_ref' => opaque_user_ref($username),
        'client_ip' => $clientIp,
        'request_id' => $requestId,
    ]);

    return response('', 200);
});
```

## Why it is fixed

Every outcome emits one structured Monolog event through `Log` with a stable `event` name and `reason`, so alert rules can match a field instead of parsing prose. Passwords, tokens, and raw emails never enter a log; the user is represented by a stable opaque reference. The JSON formatter quotes and escapes values, and fixed keys keep user input out of field names. The `request_id` links the client error to the log and the alert hook receives the same failure.

## Test idea

Capture logs with a Monolog test handler, submit a failed login with a password and a username containing a newline and `password=forged`, and assert one event is emitted, `password` is absent, the raw username is absent, an opaque user reference is logged, and the `event` and `reason` fields are fixed. Submit repeated failures and assert the alert hook fires after the configured count.
