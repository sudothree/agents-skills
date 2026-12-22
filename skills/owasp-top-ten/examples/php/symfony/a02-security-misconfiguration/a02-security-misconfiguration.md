# A02 Symfony Example: Security Misconfiguration

## Vulnerable

```yaml
# config/packages/framework.yaml
framework:
  profiler:
    enabled: true
```

```yaml
# config/packages/nelmio_cors.yaml
nelmio_cors:
  defaults:
    allow_origin: ['*']
    allow_credentials: true
  paths:
    '^/': ~
```

```php
#[Route('/debug/config', methods: ['GET'])]
public function config(): JsonResponse
{
    return new JsonResponse($_ENV);
}

// src/EventListener/ExceptionListener.php
final class ExceptionListener
{
    public function onKernelException(ExceptionEvent $event): void
    {
        $error = $event->getThrowable();
        $event->setResponse(new JsonResponse([
            'error' => $error->getMessage(),
            'trace' => $error->getTrace(),
        ], 500));
    }
}
```

## Fixed

```yaml
# config/packages/framework.yaml
framework:
  profiler:
    enabled: '%kernel.debug%'
  session:
    cookie_httponly: true
    cookie_secure: true
    cookie_samesite: lax
```

```yaml
# config/packages/nelmio_cors.yaml
nelmio_cors:
  defaults:
    allow_origin: ['%env(csv:CORS_ALLOWED_ORIGINS)%']
    allow_credentials: true
  paths:
    '^/': ~
```

```php
// src/EventSubscriber/SecurityHeadersSubscriber.php
final class SecurityHeadersSubscriber implements EventSubscriberInterface
{
    public static function getSubscribedEvents(): array
    {
        return [KernelEvents::RESPONSE => 'onResponse'];
    }

    public function onResponse(ResponseEvent $event): void
    {
        $response = $event->getResponse();
        $response->headers->set('X-Content-Type-Options', 'nosniff');
        $response->headers->set('X-Frame-Options', 'DENY');
        $response->headers->set('Content-Security-Policy', "default-src 'self'");
        $response->headers->set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    }
}
```

```php
// src/Controller/DebugController.php
final class DebugController
{
    #[Route('/debug/config', methods: ['GET'])]
    public function config(KernelInterface $kernel, Security $security): JsonResponse
    {
        if (!$kernel->isDebug() || !$security->isGranted('ROLE_ADMIN')) {
            return new JsonResponse(['error' => 'not found'], 404);
        }

        return new JsonResponse([
            'debug' => $kernel->isDebug(),
            'allowed_origins' => $_ENV['CORS_ALLOWED_ORIGINS'] ?? '',
        ]);
    }
}
```

```php
// src/EventListener/ExceptionListener.php
final class ExceptionListener
{
    public function __construct(private LoggerInterface $logger)
    {
    }

    public function onKernelException(ExceptionEvent $event): void
    {
        $requestId = bin2hex(random_bytes(8));
        $this->logger->error('unhandled error', [
            'request_id' => $requestId,
            'exception' => $event->getThrowable(),
        ]);
        $event->setResponse(new JsonResponse([
            'error' => 'internal error',
            'request_id' => $requestId,
        ], 500));
    }
}
```

## Why it is fixed

The profiler follows kernel debug mode, and CORS origins come from the environment. The response subscriber sends the security headers on every response, and CORS never combines a wildcard with credentials. The debug route requires debug mode plus `ROLE_ADMIN`. The exception listener logs the detail server-side and returns a generic body with a correlation ID.

## Test idea

Send requests for a failing route and a control route. Assert both carry the security headers, the failing response contains no stack trace or path, and an unknown origin receives no `Access-Control-Allow-Origin` echo.
