# A02 Vanilla PHP Example: Security Misconfiguration

## Vulnerable

```php
ini_set('display_errors', '1');
error_reporting(E_ALL);

header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Credentials: true');

if (isset($_GET['debug'])) {
    header('Content-Type: application/json');
    echo json_encode(getenv(), JSON_THROW_ON_ERROR);
    exit;
}

set_exception_handler(function (Throwable $error): void {
    http_response_code(500);
    header('Content-Type: application/json');
    echo json_encode([
        'error' => $error->getMessage(),
        'trace' => $error->getTrace(),
    ], JSON_THROW_ON_ERROR);
});
```

## Fixed

```php
$config = require __DIR__ . '/config.php';

ini_set('display_errors', $config['debug'] ? '1' : '0');
error_reporting(E_ALL);

header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header("Content-Security-Policy: default-src 'self'");
header('Strict-Transport-Security: max-age=31536000; includeSubDomains');

$origin = $_SERVER['HTTP_ORIGIN'] ?? '';
if ($origin !== '' && in_array($origin, $config['allowed_origins'], true)) {
    header('Access-Control-Allow-Origin: ' . $origin);
    header('Access-Control-Allow-Credentials: true');
    header('Vary: Origin');
}

if ($config['debug'] && ($_SESSION['is_admin'] ?? false) && isset($_GET['debug'])) {
    header('Content-Type: application/json');
    echo json_encode($config['safe_fields'], JSON_THROW_ON_ERROR);
    exit;
}

set_exception_handler(function (Throwable $error) use ($logger): void {
    $requestId = bin2hex(random_bytes(8));
    $logger->error('unhandled error', [
        'request_id' => $requestId,
        'exception' => $error,
    ]);
    http_response_code(500);
    header('Content-Type: application/json');
    echo json_encode([
        'error' => 'internal error',
        'request_id' => $requestId,
    ], JSON_THROW_ON_ERROR);
});
```

## Why it is fixed

Debug behavior comes from environment configuration, not a hardcoded switch. The bootstrap sends the security headers on every response, reflects only configured CORS origins, and keeps the debug output behind both debug mode and an admin session. The exception handler logs the detail server-side and returns a generic body with a correlation ID.

## Test idea

Send requests for a failing route and a control route. Assert both carry the security headers, the failing response contains no stack trace or path, and an unknown origin receives no `Access-Control-Allow-Origin` echo.
