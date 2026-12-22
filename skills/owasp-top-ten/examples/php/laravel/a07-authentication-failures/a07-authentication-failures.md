# A07 Laravel Example: Authentication Failures

## Vulnerable

```php
Route::post('/login', function (Request $request) {
    $username = (string) $request->input('username', '');
    $password = (string) $request->input('password', '');

    $user = User::where('username', $username)->first();
    if ($user === null) {
        return response()->json(['error' => 'user not found'], 401);
    }
    if ($user->password_hash !== hash('sha256', $password)) {
        return response()->json(['error' => 'wrong password'], 401);
    }

    return redirect('/home?session=' . $user->id);
});
```

## Fixed

```php
// config/session.php
return [
    'driver' => env('SESSION_DRIVER', 'database'),
    'http_only' => true,
    'secure' => env('SESSION_SECURE_COOKIE', true),
    'same_site' => 'lax',
];
```

```php
Route::post('/login', function (Request $request) {
    $credentials = $request->validate([
        'username' => 'required|string',
        'password' => 'required|string',
    ]);
    $clientIp = (string) $request->ip();

    $limiterKey = 'login:' . $credentials['username'] . '|' . $clientIp;
    if (RateLimiter::tooManyAttempts($limiterKey, 5)) {
        return response()->json(['error' => 'try again later'], 429);
    }
    RateLimiter::hit($limiterKey, 60);

    $user = User::where('username', $credentials['username'])->first();
    if ($user === null) {
        password_verify($credentials['password'], DUMMY_ARGON2ID_HASH);
        Log::warning('security.auth.login.failed', [
            'event' => 'auth.login.failed',
            'reason' => 'unknown_user',
        ]);
        return response()->json(['error' => 'invalid credentials'], 401);
    }

    if (!password_verify($credentials['password'], $user->password_hash)) {
        Log::warning('security.auth.login.failed', [
            'event' => 'auth.login.failed',
            'reason' => 'bad_password',
            'user_id' => $user->id,
        ]);
        return response()->json(['error' => 'invalid credentials'], 401);
    }

    Auth::login($user);
    $request->session()->regenerate();
    Log::info('security.auth.login.succeeded', [
        'event' => 'auth.login.succeeded',
        'user_id' => $user->id,
    ]);

    return redirect('/home');
});
```

## Why it is fixed

Unknown users and wrong passwords return the same status and body, and the unknown path still verifies a dummy hash to avoid a timing shortcut. Password verification uses the adaptive hash format. A per-user and per-source limiter slows stuffing without locking the account. Laravel regenerates the server-side session ID on login, and the session config keeps the cookie `HttpOnly`, `Secure`, and `SameSite=Lax`. Security events carry fixed event and reason fields.

## Test idea

Log in with an unknown user and with a known user and a wrong password. Assert identical status, body, and similar timing. Hit the limiter and assert 429. Log in successfully and assert the session cookie is `HttpOnly` and `Secure`, the old session ID does not remain valid, and logout invalidates it.
