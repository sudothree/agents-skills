# A07 Vanilla PHP Example: Authentication Failures

## Vulnerable

```php
$username = $_POST['username'] ?? '';
$password = $_POST['password'] ?? '';

$stmt = $pdo->prepare('SELECT id, password_hash FROM users WHERE username = ?');
$stmt->execute([$username]);
$user = $stmt->fetch(PDO::FETCH_ASSOC);

if ($user === false) {
    http_response_code(401);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'user not found'], JSON_THROW_ON_ERROR);
    exit;
}
if ($user['password_hash'] !== hash('sha256', $password)) {
    http_response_code(401);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'wrong password'], JSON_THROW_ON_ERROR);
    exit;
}

$_SESSION['user_id'] = (int) $user['id'];
header('Location: /home?session=' . $user['id']);
```

## Fixed

```php
session_set_cookie_params([
    'lifetime' => 3600,
    'path' => '/',
    'httponly' => true,
    'secure' => true,
    'samesite' => 'Lax',
]);
session_start();

$username = (string) ($_POST['username'] ?? '');
$password = (string) ($_POST['password'] ?? '');
$clientIp = $_SERVER['REMOTE_ADDR'] ?? '';

if (!$loginLimiter->allow($username . '|' . $clientIp)) {
    http_response_code(429);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'try again later'], JSON_THROW_ON_ERROR);
    exit;
}

$stmt = $pdo->prepare('SELECT id, password_hash FROM users WHERE username = ?');
$stmt->execute([$username]);
$user = $stmt->fetch(PDO::FETCH_ASSOC);

if ($user === false) {
    // Precomputed Argon2id hash used to equalize timing for unknown users.
    password_verify($password, DUMMY_ARGON2ID_HASH);
    $logger->warning('security.auth.login.failed', [
        'event' => 'auth.login.failed',
        'reason' => 'unknown_user',
    ]);
    http_response_code(401);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'invalid credentials'], JSON_THROW_ON_ERROR);
    exit;
}

if (!password_verify($password, $user['password_hash'])) {
    $logger->warning('security.auth.login.failed', [
        'event' => 'auth.login.failed',
        'reason' => 'bad_password',
        'user_id' => (int) $user['id'],
    ]);
    http_response_code(401);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'invalid credentials'], JSON_THROW_ON_ERROR);
    exit;
}

session_regenerate_id(true);
$_SESSION['user_id'] = (int) $user['id'];
$logger->info('security.auth.login.succeeded', [
    'event' => 'auth.login.succeeded',
    'user_id' => (int) $user['id'],
]);
header('Location: /home');
```

## Why it is fixed

Unknown users and wrong passwords return the same status and body, and the unknown path still verifies a dummy hash to avoid a timing shortcut. Password verification uses the adaptive hash format. A per-user and per-source limiter slows stuffing without locking the account. Session IDs rotate on login, stay in an `HttpOnly` `Secure` cookie, and never appear in a URL. Security events carry a fixed event name and reason.

## Test idea

Log in with an unknown user and with a known user and a wrong password. Assert identical status, body, and similar timing. Hit the limiter and assert 429. Log in successfully and assert the cookie is `HttpOnly` and `Secure`, the old session ID does not remain valid, and logout invalidates it.
