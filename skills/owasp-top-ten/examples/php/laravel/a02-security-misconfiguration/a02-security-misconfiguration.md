# A02 Laravel Example: Security Misconfiguration

## Vulnerable

```php
// config/app.php
return [
    'debug' => true,
    'key' => env('APP_KEY'),
];
```

```php
// config/cors.php
return [
    'paths' => ['api/*'],
    'allowed_origins' => ['*'],
    'supports_credentials' => true,
];
```

```php
Route::get('/debug/config', fn () => response()->json(config()));

// bootstrap/app.php
->withExceptions(function (Exceptions $exceptions): void {
    $exceptions->render(function (Throwable $error) {
        return response()->json([
            'error' => $error->getMessage(),
            'trace' => $error->getTrace(),
        ], 500);
    });
});
```

## Fixed

```php
// config/app.php
return [
    'debug' => (bool) env('APP_DEBUG', false),
    'key' => env('APP_KEY'),
];
```

```php
// config/cors.php
return [
    'paths' => ['api/*'],
    'allowed_origins' => array_values(array_filter(
        array_map('trim', explode(',', (string) env('CORS_ALLOWED_ORIGINS', ''))),
    )),
    'supports_credentials' => true,
];
```

```php
// app/Http/Middleware/SecurityHeaders.php
final class SecurityHeaders
{
    public function handle(Request $request, Closure $next): Response
    {
        $response = $next($request);
        $response->headers->set('X-Content-Type-Options', 'nosniff');
        $response->headers->set('X-Frame-Options', 'DENY');
        $response->headers->set('Content-Security-Policy', "default-src 'self'");
        $response->headers->set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');

        return $response;
    }
}
```

```php
// bootstrap/app.php
->withMiddleware(function (Middleware $middleware): void {
    $middleware->append(SecurityHeaders::class);
})
->withExceptions(function (Exceptions $exceptions): void {
    $exceptions->render(function (Throwable $error, Request $request) {
        $requestId = (string) $request->attributes->get(
            'request_id',
            bin2hex(random_bytes(8)),
        );
        Log::error('unhandled error', [
            'request_id' => $requestId,
            'exception' => $error,
        ]);
        $response = response()->json([
            'error' => 'internal error',
            'request_id' => $requestId,
        ], 500);
        $response->headers->set('X-Content-Type-Options', 'nosniff');
        $response->headers->set('X-Frame-Options', 'DENY');
        $response->headers->set('Content-Security-Policy', "default-src 'self'");
        $response->headers->set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
        return $response;
    });
});
```

```php
if (config('app.debug')) {
    Route::get('/debug/config', function (Request $request) {
        abort_unless($request->user()?->is_admin === true, 404);

        return response()->json(config('app.safe_fields', []));
    });
}
```

## Why it is fixed

Debug mode and CORS origins come from the environment. The `SecurityHeaders` middleware applies to every response, and CORS never combines a wildcard with credentials. The debug route exists only when configuration enables it and requires an admin user. The exception renderer logs the detail, repeats the security headers on the error response, and returns a generic body with a correlation ID.

## Test idea

Send requests for a failing route and a control route. Assert both carry the security headers, the failing response contains no stack trace or path, and an unknown origin receives no `Access-Control-Allow-Origin` echo.
