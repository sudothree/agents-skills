# A09 Vanilla PHP Example: Security Logging and Alerting Failures

## Vulnerable

```php
$username = $_POST['username'] ?? '';
$password = $_POST['password'] ?? '';

if (!$auth->check($username, $password)) {
    error_log("login failed for {$username} password={$password}");
    http_response_code(401);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'invalid credentials'], JSON_THROW_ON_ERROR);
    exit;
}

http_response_code(200);
```

## Fixed

```php
$username = (string) ($_POST['username'] ?? '');
$password = (string) ($_POST['password'] ?? '');
$requestId = $_SERVER['HTTP_X_REQUEST_ID'] ?? bin2hex(random_bytes(8));
$clientIp = $_SERVER['REMOTE_ADDR'] ?? '';

try {
    $ok = $auth->check($username, $password);
    $error = null;
} catch (Throwable $caught) {
    $ok = false;
    $error = $caught;
}

if ($error !== null || !$ok) {
    $reason = $error !== null ? 'check_error' : 'bad_password';
    $userRef = opaque_user_ref($username);
    $logger->warning('security.auth.login.failed', [
        'event' => 'auth.login.failed',
        'reason' => $reason,
        'user_ref' => $userRef,
        'client_ip' => $clientIp,
        'request_id' => $requestId,
    ]);
    $alerts->onLoginFailure($userRef, $clientIp);
    http_response_code(401);
    header('Content-Type: application/json');
    echo json_encode([
        'error' => 'invalid credentials (' . $requestId . ')',
    ], JSON_THROW_ON_ERROR);
    exit;
}

$logger->info('security.auth.login.succeeded', [
    'event' => 'auth.login.succeeded',
    'user_ref' => opaque_user_ref($username),
    'client_ip' => $clientIp,
    'request_id' => $requestId,
]);
http_response_code(200);
```

## Why it is fixed

Every outcome emits one structured Monolog event with a stable `event` name and `reason`, so alert rules can match a field instead of parsing prose. Passwords, tokens, and raw emails never enter a log; the user is represented by a stable opaque reference. The JSON formatter quotes and escapes values, and fixed keys keep user input out of field names. The `request_id` links the client error to the log and the alert hook receives the same failure.

## Test idea

Capture logs with Monolog's test handler, submit a failed login with a password and a username containing a newline and `password=forged`, and assert one event is emitted, `password` is absent, the raw username is absent, an opaque user reference is logged, and the `event` and `reason` fields are fixed. Submit repeated failures and assert the alert hook fires after the configured count.
