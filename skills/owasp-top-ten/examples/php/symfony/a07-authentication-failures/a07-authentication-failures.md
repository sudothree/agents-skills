# A07 Symfony Example: Authentication Failures

## Vulnerable

```php
#[Route('/login', methods: ['POST'])]
public function login(Request $request, Connection $db): Response
{
    $username = (string) $request->request->get('username', '');
    $password = (string) $request->request->get('password', '');

    $user = $db->fetchAssociative(
        'SELECT id, password_hash FROM users WHERE username = ?',
        [$username],
    );
    if ($user === false) {
        return new JsonResponse(['error' => 'user not found'], 401);
    }
    if ($user['password_hash'] !== hash('sha256', $password)) {
        return new JsonResponse(['error' => 'wrong password'], 401);
    }

    $request->getSession()->set('user_id', (int) $user['id']);

    return new RedirectResponse('/home?session=' . $user['id']);
}
```

## Fixed

```yaml
# config/packages/framework.yaml
framework:
  session:
    cookie_httponly: true
    cookie_secure: true
    cookie_samesite: lax
```

```php
#[Route('/login', methods: ['POST'])]
public function login(
    Request $request,
    Connection $db,
    RateLimiterFactory $loginLimiter,
    LoggerInterface $logger,
): Response {
    $username = (string) $request->request->get('username', '');
    $password = (string) $request->request->get('password', '');
    $clientIp = (string) $request->getClientIp();

    if (!$loginLimiter->create($username . '|' . $clientIp)->consume(1)->isAccepted()) {
        return new JsonResponse(['error' => 'try again later'], 429);
    }

    $user = $db->fetchAssociative(
        'SELECT id, password_hash FROM users WHERE username = ?',
        [$username],
    );
    if ($user === false) {
        password_verify($password, DUMMY_ARGON2ID_HASH);
        $logger->warning('security.auth.login.failed', [
            'event' => 'auth.login.failed',
            'reason' => 'unknown_user',
        ]);
        return new JsonResponse(['error' => 'invalid credentials'], 401);
    }
    if (!password_verify($password, $user['password_hash'])) {
        $logger->warning('security.auth.login.failed', [
            'event' => 'auth.login.failed',
            'reason' => 'bad_password',
            'user_id' => (int) $user['id'],
        ]);
        return new JsonResponse(['error' => 'invalid credentials'], 401);
    }

    $session = $request->getSession();
    $session->migrate(true);
    $session->set('user_id', (int) $user['id']);

    $logger->info('security.auth.login.succeeded', [
        'event' => 'auth.login.succeeded',
        'user_id' => (int) $user['id'],
    ]);

    return new RedirectResponse('/home');
}
```

## Why it is fixed

Unknown users and wrong passwords return the same status and body, and the unknown path still verifies a dummy hash to avoid a timing shortcut. Password verification uses the adaptive hash format. A per-user and per-source limiter slows stuffing without locking the account. Symfony migrates the server-side session ID on login, and the framework config keeps the cookie `HttpOnly`, `Secure`, and `SameSite=Lax`. Security events carry fixed event and reason fields.

## Test idea

Use `KernelBrowser` to log in with an unknown user and with a known user and a wrong password. Assert identical status, body, and similar timing. Hit the limiter and assert 429. Log in successfully and assert the session cookie is `HttpOnly` and `Secure`, the old session ID does not remain valid, and logout invalidates it.
